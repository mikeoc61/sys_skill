#!/usr/bin/env python3
"""Claude Code PreToolUse hook for Bash: refuse commands on sys_agent's
hard-deny list (recursive rm/chmod of /, mkfs, dd or redirection onto a raw
block device, fork bomb).

The rules are is_denied() from skills/sys-host/scripts/run.py, a verbatim copy of
sys_agent's. Because a host agent often wraps the real command, the hook
also looks one level in, recursively up to MAX_DEPTH:
  - `sh|bash|zsh|dash|ksh -c '<cmd>'`
  - `ssh [opts] host '<cmd>'` (the remote command)
  - `run.py -- <cmd>` and `run.py --b64 <literal base64>`
A `--b64 "$(...)"` value is not visible here; run.py checks the decoded
command itself before running it, on whichever host it runs.

This is a backstop for a few irrecoverable patterns, not a sandbox: it does
not try to see through eval, xargs, find -exec, scripts on disk or other
indirection. A hook failure allows the command (exit 1, non-blocking) so a
bug here cannot take Bash away from the session.

Each block is appended to the local audit log (run.py's audit(), "via":
"hook", with the Claude Code session id). Allowed commands are not logged
here; run.py logs the ones it runs.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import shlex
import sys

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.abspath(__file__)), os.pardir, "skills", "sys-host",
    "scripts"))
from run import _deny_real_argv, audit, is_denied  # noqa: E402

MAX_DEPTH = 4
_SHELLS = frozenset(("sh", "bash", "zsh", "dash", "ksh"))
# ssh options that take a value (ssh(1) synopsis).
_SSH_OPTS_WITH_VALUE = frozenset("BbcDEeFIiJLlmOoPpQRSWw")
_SEPARATOR_CHARS = frozenset(";&|()")
_REDIRECT_CHARS = frozenset("<>")


def _argvs(cmd: str) -> list[list[str]]:
    """Quote-aware split of a command line into simple commands' argvs.
    Unlike is_denied's separator regex, a `|` or `;` inside quotes stays
    part of its word, so `ssh h 'a; b'` keeps its remote command whole.
    Redirection operators and their targets are dropped."""
    lex = shlex.shlex(cmd, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    out: list[list[str]] = []
    cur: list[str] = []
    skip_next = False
    try:
        for tok in lex:
            if skip_next:
                skip_next = False
                continue
            if tok and set(tok) <= _SEPARATOR_CHARS:
                if cur:
                    out.append(cur)
                cur = []
            elif tok and set(tok) <= _REDIRECT_CHARS | {"&"}:
                skip_next = True
            else:
                cur.append(tok)
    except ValueError:                      # unbalanced quotes
        return out + ([cur] if cur else [])
    if cur:
        out.append(cur)
    return out


def _shell_c(args: list[str]) -> str | None:
    for i, a in enumerate(args):
        if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
            return args[i + 1] if i + 1 < len(args) else None
        if not a.startswith("-"):
            return None                     # a script operand, not -c
    return None


def _ssh_remote(args: list[str]) -> str | None:
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            break
        if not a.startswith("-") or a == "-":
            break
        if len(a) == 2 and a[1] in _SSH_OPTS_WITH_VALUE:
            i += 2                          # -p 2200, -o Opt=val
        else:
            i += 1                          # -t, -p2200, -oOpt=val
    rest = args[i + 1:]                     # skip the destination
    return " ".join(rest) if rest else None


def _run_py(args: list[str]) -> str | None:
    for i, a in enumerate(args):
        if a == "--":
            return " ".join(args[i + 1:]) or None
        if a == "--b64" and i + 1 < len(args):
            try:
                return base64.b64decode(args[i + 1], validate=True).decode()
            except (binascii.Error, UnicodeDecodeError):
                return None
    return None


def _inner(argv: list[str]) -> str | None:
    """The command string a wrapper will run, or None."""
    argv = _deny_real_argv(argv)
    if not argv:
        return None
    base = argv[0].rsplit("/", 1)[-1]
    args = argv[1:]
    if base in _SHELLS:
        return _shell_c(args)
    if base == "ssh":
        return _ssh_remote(args)
    if base == "run.py" or (base.startswith("python") and (
            "--b64" in args or any(a.endswith("run.py") for a in args))):
        return _run_py(args)
    return None


def check(cmd: str, depth: int = 0) -> str | None:
    """Reason the command is denied, or None."""
    why = is_denied(cmd)
    if why or depth >= MAX_DEPTH:
        return why
    for argv in _argvs(cmd):
        inner = _inner(argv)
        if inner:
            why = check(inner, depth + 1)
            if why:
                return why
    return None


def main() -> int:
    try:
        event = json.load(sys.stdin)
        if event.get("tool_name") != "Bash":
            return 0
        cmd = (event.get("tool_input") or {}).get("command") or ""
        why = check(cmd)
    except Exception as e:                  # noqa: BLE001
        print(f"sys-host deny hook error (command allowed): {e}",
              file=sys.stderr)
        return 1
    if why:
        audit("deny", cmd, via="hook", reason=why,
              session_id=event.get("session_id"), cwd=event.get("cwd"))
        json.dump({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": (
                f"Blocked by the sys-host deny list: {why}. This cannot be "
                "overridden from the agent. If the operation is really "
                "intended, ask the user to run it in their own terminal."),
        }}, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
