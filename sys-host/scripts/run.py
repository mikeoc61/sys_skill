#!/usr/bin/env python3
"""Run one shell command with sys_agent's safeguards and print a JSON result.

Extracted from sys_agent.py (v1.32.0): the output and timeout constants,
the hard-deny list (_FORKBOMB_RE, _DENY_* tables, _deny_* helpers,
is_denied), CmdResult, _terminate_group, _decode_output and execute() are
unchanged; only this header, the signal handling and main() are new. In
this skill there is no approval prompt, so the deny list is the last check
before a command runs. Stdlib only, Python 3.9+, POSIX.

Usage:
  run.py [--timeout SECONDS] [--no-audit] -- COMMAND...  (words joined)
  run.py [--timeout SECONDS] [--no-audit] --b64 BASE64   (base64-encoded)

A command matching the hard-deny list is not run (exit 126). Otherwise it
runs under /bin/sh in its own session with stdin at /dev/null.
On timeout (exit 124) or when a stream passes OUTPUT_CAPTURE_MAX_BYTES
(exit 125) the whole process group is stopped. Prints one JSON object
{returncode, stdout, stderr, truncated}, each stream clipped to
OUTPUT_MAX_CHARS by cutting the middle, and exits with the command's code.
Each run or block appends one JSON line to the audit log on this host
(see audit()); --no-audit or SYS_AUDIT_LOG=off skips it.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import json
import os
import platform
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any

# Limit stdout and stderr sent to the model, in characters per stream.
# Keep both ends because errors often appear at the end.
OUTPUT_MAX_CHARS = 8000

# Limit how much output execute() buffers per stream while a command runs.
# OUTPUT_MAX_CHARS applies only after the command ends, so without this an
# endless writer (`yes`, unbounded journalctl) grew to gigabytes on the Pi.
# Past the limit the process group is stopped and the command reports 125.
OUTPUT_CAPTURE_MAX_BYTES = 4 * 1024 * 1024

# Command timeout in seconds, overridable with SYS_COMMAND_TIMEOUT.
# Allow time for package upgrades on slower hosts. Stop the whole process
# group on timeout so helpers such as dpkg do not keep running on their own.
COMMAND_TIMEOUT = 120                          # override: SYS_COMMAND_TIMEOUT


# Block these dangerous patterns even after approval. This is a backstop, not
# the security boundary: the approval prompt is the gate. The checks inspect
# arguments, so "rm -rf /home/x" can still reach the approval prompt
# while "rm -rf /" and "sudo rm -rf /*" are blocked.

# Check for fork bombs before splitting on shell separators.
_FORKBOMB_RE = re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&?\s*\}\s*;\s*:")

# Shell segment separators: ; newline && || | and a bare & (but not >& / 2>&1).
_DENY_SEG_RE = re.compile(r";|\n|&&|\|\||\||(?<![>\d])&(?!>)")

# Wrapper commands whose real target is a later token.
_DENY_WRAPPERS = frozenset((
    "sudo", "doas", "env", "nice", "ionice", "nohup", "time",
    "command", "exec", "stdbuf", "setsid", "timeout",
))
# Wrapper options that consume the following token as their value.
_DENY_OPTS_WITH_VALUE = frozenset((
    "-u", "--user", "-g", "--group", "-n", "-c", "-C", "--chdir",
    "-k", "--signal", "-s", "--kill-after",
))

_DENY_RECURSIVE_SHORT = re.compile(r"^-[a-zA-Z]*[rR][a-zA-Z]*$")
_DENY_ROOT_TARGETS = frozenset(("/", "/*", "/.", "//"))
_DENY_BLOCKDEV_RE = re.compile(r"/dev/(?:sd|nvme|mmcblk|vd|hd|disk|loop)\w*\Z")
_DENY_OF_DEV_RE = re.compile(
    r"\Aof=/dev/(?:sd|nvme|mmcblk|vd|hd|disk|loop)\w*", re.I)
_DENY_REDIR_RE = re.compile(r"\A\d?>>?\|?(.*)\Z")


def _deny_real_argv(tokens: list[str]) -> list[str]:
    """Strip VAR=val assignments and wrapper commands; return the real argv."""
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if (not t.startswith("-") and "=" in t
                and t.split("=", 1)[0].isidentifier()):
            i += 1
            continue
        base = t.rsplit("/", 1)[-1]
        if base in _DENY_WRAPPERS:
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                consumes = tokens[i] in _DENY_OPTS_WITH_VALUE
                i += 1
                if consumes and i < len(tokens):
                    i += 1
            # timeout takes a mandatory positional DURATION before the command.
            if base == "timeout" and i < len(tokens):
                i += 1
            continue
        return tokens[i:]
    return []


def _deny_is_recursive(flags: list[str]) -> bool:
    return any(f == "--recursive" or _DENY_RECURSIVE_SHORT.match(f)
               for f in flags)


def _deny_argv(argv: list[str]) -> str | None:
    if not argv:
        return None
    cmd = argv[0].rsplit("/", 1)[-1]
    args = argv[1:]
    flags = [a for a in args if a.startswith("-") and a != "-"]
    positionals = [a for a in args if not a.startswith("-")]
    if cmd == "rm" and _deny_is_recursive(flags):
        if any(p in _DENY_ROOT_TARGETS for p in positionals):
            return "recursive delete targeting the filesystem root"
    if cmd == "chmod" and _deny_is_recursive(flags):
        # chmod's first positional is the mode; path operands follow.
        if any(p in _DENY_ROOT_TARGETS for p in positionals[1:]):
            return "recursive chmod on the filesystem root"
    if cmd == "mkfs" or cmd.startswith("mkfs."):
        return "filesystem format (mkfs)"
    if cmd == "dd" and any(_DENY_OF_DEV_RE.match(a) for a in args):
        return "dd writing directly to a raw block device"
    return None


def _deny_redirect(tokens: list[str]) -> str | None:
    for j, t in enumerate(tokens):
        m = _DENY_REDIR_RE.match(t)
        if not m:
            continue
        target = m.group(1) or (tokens[j + 1] if j + 1 < len(tokens) else "")
        if _DENY_BLOCKDEV_RE.match(target):
            return "redirection overwriting a raw block device"
    return None


def is_denied(cmd: str) -> str | None:
    """
    Return a human-readable reason if cmd matches a hard-deny rule, else None.
    Intent-based: each ;|&&-separated segment is tokenised and its real argv
    (past VAR=val assignments and sudo/env/timeout wrappers) is inspected, so
    legitimate non-root targets are permitted and trivial reformatting
    (flag order, extra spaces, /bin/rm) does not evade the rule.
    """
    if _FORKBOMB_RE.search(cmd):
        return "fork bomb"
    for seg in _DENY_SEG_RE.split(cmd):
        seg = seg.strip()
        if not seg:
            continue
        try:
            toks = shlex.split(seg)
        except ValueError:
            # Unbalanced quotes — fall back to a whitespace split.
            toks = seg.split()
        why = _deny_argv(_deny_real_argv(toks)) or _deny_redirect(toks)
        if why:
            return why
    return None


@dataclass
class CmdResult:
    command: str
    returncode: int
    stdout: str
    stderr: str
    truncated: bool = False

    @staticmethod
    def _clip(text: str, stream: str) -> tuple[str, bool]:
        """Fit `text` to OUTPUT_MAX_CHARS by cutting the MIDDLE. Head-only
        truncation dropped exactly the part a log or a failed build puts
        last, so the model reasoned from the preamble and never saw the
        error. The marker states how much is missing so the model can ask
        for a narrower read instead of assuming it saw everything."""
        if len(text) <= OUTPUT_MAX_CHARS:
            return text, False
        head = OUTPUT_MAX_CHARS // 2
        tail = OUTPUT_MAX_CHARS - head
        omitted = len(text) - head - tail
        return (f"{text[:head]}\n...[{stream} truncated: {omitted} chars "
                f"omitted from the middle]...\n{text[-tail:]}"), True

    def as_tool_payload(self) -> str:
        out, cut_out = self._clip(self.stdout, "stdout")
        err, cut_err = self._clip(self.stderr, "stderr")
        if cut_out or cut_err:
            self.truncated = True
        return json.dumps({
            "returncode": self.returncode,
            "stdout": out,
            "stderr": err,
            "truncated": self.truncated,
        })


# Give the group time to exit after SIGTERM before using SIGKILL.
# Limit the final wait for the shell so cancellation cannot hang the REPL.
_GROUP_TERM_GRACE = 5.0
_GROUP_KILL_WAIT = 5.0


def _terminate_group(proc: subprocess.Popen) -> None:
    """
    Bounded SIGTERM-then-SIGKILL of the command's entire process group.
    subprocess's own timeout only kills the immediate child (the shell), which
    leaves grandchildren (e.g. apt-get under /bin/sh) orphaned.

    Requires start_new_session=True, which makes the shell the leader of a new
    group: pgid == proc.pid. Using the pid directly instead of
    os.getpgid(proc.pid) keeps cleanup working once the shell has been reaped,
    when that lookup raises ProcessLookupError and would abandon the group.

    Escalation is driven by probing the group with signal 0, never by the
    shell's exit status. The shell almost always dies on the first SIGTERM, so
    waiting on it says nothing about whether the group is clear — a descendant
    that ignores SIGTERM outlives it, and returning on the shell's exit (as
    this once did) meant SIGKILL was never sent. The shell is reaped first so
    its zombie does not keep the group looking alive.

    POSIX only; without killpg this degrades to killing the direct child.
    """
    killpg = getattr(os, "killpg", None)
    if killpg is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        return
    pgid = proc.pid                     # group leader, per start_new_session
    try:
        killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        return
    deadline = time.monotonic() + _GROUP_TERM_GRACE
    try:
        # Reap the shell so it stops counting as a live member of the group.
        proc.wait(timeout=_GROUP_TERM_GRACE)
    except subprocess.TimeoutExpired:
        pass
    while True:
        try:
            killpg(pgid, 0)             # anyone left?
        except ProcessLookupError:
            return                      # group is clear; SIGTERM was enough
        except PermissionError:
            break                       # alive but not ours to probe
        if time.monotonic() >= deadline:
            break
        time.sleep(0.1)
    try:
        killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        return
    try:
        proc.wait(timeout=_GROUP_KILL_WAIT)
    except subprocess.TimeoutExpired:
        pass


def _decode_output(data: bytes) -> str:
    """Bytes -> text the way text-mode pipes did (locale encoding, universal
    newlines), except that undecodable bytes are replaced: a strict decode
    turned any binary output into an "exec error" with nothing shown."""
    text = data.decode(errors="replace")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def execute(cmd: str) -> CmdResult:
    """Run one approved command in its own session and return its result.

    stdin is /dev/null. Inherited, it was the REPL's terminal: the new
    session has no controlling tty, so nothing stops the child reading it,
    and a command that asked a question (`apt-get` without -y, `rm -i`)
    waited unseen behind the spinner until the timeout while consuming the
    user's keystrokes. With /dev/null such a command gets EOF and fails at
    once, which the model can see and correct.

    Output is read by one thread per stream into buffers capped at
    OUTPUT_CAPTURE_MAX_BYTES. The threads keep draining past the cap so the
    child never blocks on a full pipe; the main thread sees the overflow and
    stops the group. As with communicate(), the command is done only when
    both pipes reach EOF and the shell has exited, so a backgrounded
    descendant holding a pipe still runs into COMMAND_TIMEOUT.
    """
    try:
        proc = subprocess.Popen(
            cmd, shell=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except Exception as e:                  # noqa: BLE001
        return CmdResult(cmd, 1, "", f"exec error: {e}")

    cap = OUTPUT_CAPTURE_MAX_BYTES
    overflow = threading.Event()

    def pump(pipe: Any, buf: bytearray) -> None:
        try:
            while chunk := pipe.read1(65536):
                room = cap - len(buf)
                if room > 0:
                    buf.extend(chunk[:room])
                if len(chunk) > room:
                    overflow.set()
        except (OSError, ValueError):
            pass

    out_buf, err_buf = bytearray(), bytearray()
    pumps = [
        threading.Thread(target=pump, args=(proc.stdout, out_buf),
                         name="exec-stdout", daemon=True),
        threading.Thread(target=pump, args=(proc.stderr, err_buf),
                         name="exec-stderr", daemon=True),
    ]
    for t in pumps:
        t.start()

    def collect() -> tuple[str, str]:
        # Stop waiting if a process outside the group still holds a pipe open.
        # Keep whatever output the reader collected so far.
        for t in pumps:
            t.join(timeout=5)
        if not any(t.is_alive() for t in pumps):
            for pipe in (proc.stdout, proc.stderr):
                try:
                    pipe.close()
                except (OSError, ValueError):
                    pass
        return _decode_output(bytes(out_buf)), _decode_output(bytes(err_buf))

    deadline = time.monotonic() + COMMAND_TIMEOUT
    stopped = ""                            # "" | "timeout" | "overflow"
    try:
        while any(t.is_alive() for t in pumps):
            if overflow.is_set():
                stopped = "overflow"
                break
            if time.monotonic() >= deadline:
                stopped = "timeout"
                break
            pumps[0].join(0.05)
            pumps[1].join(0.05)
        if not stopped:
            if overflow.is_set():           # crossed the cap on its last write
                stopped = "overflow"
            else:
                try:
                    proc.wait(timeout=max(0.0, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    stopped = "timeout"
        if stopped:
            _terminate_group(proc)
        out, err = collect()
    except KeyboardInterrupt:
        # Kill the group before unwinding so Ctrl-C never orphans a command.
        _terminate_group(proc)
        raise
    except Exception as e:                  # noqa: BLE001
        _terminate_group(proc)
        return CmdResult(cmd, 1, "", f"exec error: {e}")
    if stopped == "timeout":
        return CmdResult(cmd, 124, out, f"TIMEOUT after {COMMAND_TIMEOUT}s")
    if stopped == "overflow":
        return CmdResult(cmd, 125, out, (
            f"OUTPUT LIMIT: the command wrote more than {cap} bytes and was "
            "stopped. Narrow it (head, tail, grep, -n, --since) and rerun."))
    return CmdResult(cmd, proc.returncode, out, err)


# -----------------------------------------------------------------------------
# Command-line entry point (not in sys_agent)
# -----------------------------------------------------------------------------

USAGE = ("usage: run.py [--timeout SECONDS] [--no-audit] -- COMMAND...\n"
         "       run.py [--timeout SECONDS] [--no-audit] --b64 BASE64")

# Audit log: sys_agent's JSON-lines record format (docs/technical-reference.md,
# "Audit log"), written by this skill rather than copied from sys_agent,
# whose writer prints through its REPL. Differences: provider and model are
# unknown here and omitted; "via" says which part wrote the record ("run.py"
# or "hook"); actions are only "run" and "deny", since approvals happen in
# the host agent, out of sight. Observability, not a control.
AUDIT_LOG_DEFAULT = "~/.config/sys_skill/audit.log"
_AUDIT_OFF_VALUES = frozenset(("", "off", "0", "false", "none"))


def audit(action: str, command: str, *, via: str, **fields: Any) -> None:
    """Append one record to the audit log on this host. SYS_AUDIT_LOG sets
    the path or turns logging off; SYS_AUDIT_BODY=on adds stdout/stderr
    (capped at OUTPUT_MAX_CHARS; they may carry secrets). Fields that are
    None are left out. Never raises: a failure is one line on stderr, and
    the command's result is unaffected."""
    try:
        raw = os.environ.get("SYS_AUDIT_LOG", AUDIT_LOG_DEFAULT)
        if raw.strip().lower() in _AUDIT_OFF_VALUES:
            return
        path = os.path.expanduser(os.path.expandvars(raw.strip()))
        rec: dict[str, Any] = {
            "ts": datetime.datetime.now(datetime.timezone.utc)
                  .strftime("%Y-%m-%dT%H:%M:%SZ"),
            "host": platform.node(),
            "via": via,
            "action": action,
            "command": command,
        }
        body = os.environ.get("SYS_AUDIT_BODY", "off").strip().lower() == "on"
        for k, v in fields.items():
            if v is None:
                continue
            if k in ("stdout", "stderr"):
                if not body:
                    continue
                v = v[:OUTPUT_MAX_CHARS]
            rec[k] = v
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception as e:                  # noqa: BLE001
        print(f"[audit: write failed ({e}); command unaffected]",
              file=sys.stderr)


def _interrupt(signum: int, frame: Any) -> None:
    """The host agent stops a tool call with SIGTERM, and a dropped ssh
    session sends SIGHUP. Either would kill this process and orphan the
    command's group, so turn them into KeyboardInterrupt, which execute()
    answers by stopping the group before unwinding."""
    raise KeyboardInterrupt


def main(argv: list[str]) -> int:
    global COMMAND_TIMEOUT
    try:
        COMMAND_TIMEOUT = int(os.environ.get("SYS_COMMAND_TIMEOUT",
                                             COMMAND_TIMEOUT))
    except ValueError:
        pass
    cmd = None
    use_audit = True
    args = list(argv)
    while args:
        a = args.pop(0)
        if a == "--":
            cmd = " ".join(args)
            break
        if a == "--timeout" and args:
            try:
                COMMAND_TIMEOUT = max(1, int(args.pop(0)))
            except ValueError:
                print(USAGE, file=sys.stderr)
                return 2
        elif a == "--b64" and args:
            try:
                cmd = base64.b64decode(args.pop(0), validate=True).decode()
            except (binascii.Error, UnicodeDecodeError) as e:
                print(f"run.py: bad --b64 value: {e}", file=sys.stderr)
                return 2
        elif a == "--no-audit":
            use_audit = False
        elif a in ("-h", "--help"):
            print(USAGE)
            return 0
        else:
            print(USAGE, file=sys.stderr)
            return 2
    if not cmd or not cmd.strip():
        print(USAGE, file=sys.stderr)
        return 2
    deny = is_denied(cmd)
    if deny:
        if use_audit:
            audit("deny", cmd, via="run.py", reason=deny)
        print(CmdResult(cmd, 126, "", (
            f"BLOCKED by the sys-host deny list: {deny}. The command was not "
            "run. This is not overridable from the agent; if the operation "
            "is really intended, the user must run it in their own "
            "terminal.")).as_tool_payload())
        return 126
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, _interrupt)
    note = None
    try:
        result = execute(cmd)
    except KeyboardInterrupt:
        result = CmdResult(cmd, 130, "", "INTERRUPTED: command group stopped")
        note = "interrupted (command group stopped)"
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, signal.SIG_DFL)  # the group is gone; just exit
    payload = result.as_tool_payload()      # sets result.truncated
    print(payload, flush=True)
    if use_audit:
        audit("run", cmd, via="run.py", returncode=result.returncode,
              truncated=result.truncated, note=note,
              stdout=result.stdout, stderr=result.stderr)
    rc = result.returncode
    if rc < 0:                          # killed by signal N: shell convention
        rc = 128 - rc
    return rc if rc <= 255 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
