#!/usr/bin/env python3
"""Deny-list tests for sys-host: run.py's gate and the PreToolUse hook.

NO-SPAWN invariant (from sys_agent): no denied string may reach a real
subprocess. run.py's execute() is replaced by a recording stub for every
main() call here and is never restored, and the mutation checks remove a
gate only while that stub is in place. The hook is exercised in-process
and as a subprocess (the hook itself spawns nothing).

Usage: python3 tests/test_deny.py      exit 0 when every check passes
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "sys-host", "skills", "sys-host", "scripts")
HOOK = os.path.join(ROOT, "sys-host", "hooks", "deny_hook.py")
sys.path[:0] = [SCRIPTS, os.path.dirname(HOOK)]
sys.dont_write_bytecode = True
os.environ["SYS_AUDIT_LOG"] = "off"     # never touch the real audit log

import run          # noqa: E402
import deny_hook    # noqa: E402

# --- NO-SPAWN: stub execute() before anything can call it -------------------
SPAWNED: list[str] = []


def _no_spawn(cmd: str) -> run.CmdResult:
    SPAWNED.append(cmd)
    return run.CmdResult(cmd, 0, "stub\n", "")


run.execute = _no_spawn

failures = 0


def ok(cond: bool, label: str) -> None:
    global failures
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        failures += 1


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


DENIED_DIRECT = [
    "rm -rf /",
    "sudo rm -fr /",
    "/bin/rm -r -f /*",
    "env FOO=1 timeout 5 rm --recursive /",
    "chmod -R 777 /",
    "mkfs.ext4 /dev/sda1",
    "dd if=/dev/zero of=/dev/sda bs=1M",
    "echo x > /dev/nvme0n1",
    ":(){ :|:& };:",
]
DENIED_WRAPPED = [
    "bash -c 'rm -rf /'",
    "sh -lc \"sudo rm -rf /\"",
    "ssh myhost 'sudo rm -rf /'",
    "ssh -p 2200 -o ConnectTimeout=15 myhost sudo mkfs.ext4 /dev/sda1",
    "ssh myhost 'echo hi; rm -rf /'",
    "ssh myhost 'journalctl -n1 | tail; dd if=/dev/zero of=/dev/mmcblk0'",
    "timeout 5 ssh myhost rm -rf /",
    "ssh myhost \"bash -c 'dd if=/dev/zero of=/dev/mmcblk0'\"",
    "python3 sys-host/scripts/run.py -- rm -rf /",
    "sys-host/scripts/run.py --timeout 5 -- sudo rm -rf /",
    f"ssh myhost python3 - --b64 {b64('sudo rm -rf /')} < run.py",
    f"python3 run.py --b64 {b64('bash -c ' + chr(39) + 'mkfs.ext4 /dev/sdb' + chr(39))}",
]
ALLOWED = [
    "ls -l",
    "rm -rf /tmp/build",
    "sudo rm -rf /var/cache/foo",
    "grep 'rm -rf /' notes.txt",
    "echo \"bash -c 'rm -rf /'\"",
    "git commit -m 'guard against rm -rf /'",
    "dd if=/dev/sda of=/tmp/disk.img count=1",
    "ssh myhost",
    "ssh myhost uptime",
    "ssh -p 2200 myhost 'journalctl -u x -n 50 | tail -5'",
    "bash -c 'ls /'",
    "bash script.sh -c foo",
    f"ssh myhost python3 - --b64 {b64('uptime')} < run.py",
    "ssh myhost python3 - --b64 \"$(printf '%s' 'uptime' | base64)\" < run.py",
    "python3 run.py -- systemctl --failed",
    "python3 run.py --b64 '!!notbase64'",
    "bash -c 'unbalanced",
]

# --- 1. hook decision logic -------------------------------------------------
for c in DENIED_DIRECT + DENIED_WRAPPED:
    ok(deny_hook.check(c) is not None, f"hook denies: {c}")
for c in ALLOWED:
    ok(deny_hook.check(c) is None, f"hook allows: {c}")

# sys_agent's own is_denied must miss the wrapped forms: that is the gap the
# hook's unwrapping fills (if this fails, the wrapped cases prove nothing new).
missed = [c for c in DENIED_WRAPPED if run.is_denied(c) is None]
ok(len(missed) >= len(DENIED_WRAPPED) - 2,
   f"is_denied alone misses wrapped forms ({len(missed)}/{len(DENIED_WRAPPED)})")


# --- 2. hook wire format (subprocess; the hook spawns nothing) ---------------
def hook(event: dict) -> tuple[int, str, str]:
    p = subprocess.run([sys.executable, "-B", HOOK], input=json.dumps(event),
                       capture_output=True, text=True, timeout=10)
    return p.returncode, p.stdout, p.stderr


rc, out, _ = hook({"tool_name": "Bash", "tool_input": {"command": "sudo rm -rf /"}})
try:
    hso = json.loads(out)["hookSpecificOutput"]
    ok(rc == 0 and hso["hookEventName"] == "PreToolUse"
       and hso["permissionDecision"] == "deny"
       and "filesystem root" in hso["permissionDecisionReason"],
       "hook prints a PreToolUse deny decision")
except (ValueError, KeyError) as e:
    ok(False, f"hook deny output parses ({e}): {out!r}")
rc, out, _ = hook({"tool_name": "Bash", "tool_input": {"command": "uptime"}})
ok(rc == 0 and out == "", "hook is silent for an allowed command")
rc, out, _ = hook({"tool_name": "Read", "tool_input": {"file_path": "/"}})
ok(rc == 0 and out == "", "hook ignores other tools")
p = subprocess.run([sys.executable, "-B", HOOK], input="not json",
                   capture_output=True, text=True, timeout=10)
ok(p.returncode == 1 and p.stdout == "" and "allowed" in p.stderr,
   "hook fails open (exit 1, non-blocking) on bad input")


# --- 3. run.py gate (execute stubbed) ----------------------------------------
def run_main(argv: list[str]) -> tuple[int, dict]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = run.main(argv)
    return rc, json.loads(buf.getvalue())


for argv in (["--", "rm", "-rf", "/"],
             ["--b64", b64("sudo rm -rf /")],
             ["--", "dd if=/dev/zero of=/dev/sda"],
             ["--b64", b64(":(){ :|:& };:")]):
    SPAWNED.clear()
    rc, res = run_main(argv)
    ok(rc == 126 and res["returncode"] == 126
       and res["stderr"].startswith("BLOCKED") and not SPAWNED,
       f"run.py blocks without spawning: {argv}")
SPAWNED.clear()
rc, res = run_main(["--", "uptime"])
ok(rc == 0 and SPAWNED == ["uptime"], "run.py passes an allowed command to execute()")

# --- 4. mutation checks (gate removed, payload still neutralized) ------------
real_is_denied = run.is_denied
run.is_denied = lambda cmd: None
SPAWNED.clear()
rc, _ = run_main(["--", "rm", "-rf", "/"])
ok(rc == 0 and SPAWNED == ["rm -rf /"],
   "mutation: without is_denied, run.py would run it (reached the stub)")
run.is_denied = real_is_denied

real_inner = deny_hook._inner
deny_hook._inner = lambda argv: None
caught = [c for c in DENIED_WRAPPED if deny_hook.check(c)]
ok(len(caught) < len(DENIED_WRAPPED),
   f"mutation: without unwrapping the hook misses wrapped forms "
   f"({len(DENIED_WRAPPED) - len(caught)} missed)")
deny_hook._inner = real_inner

ok(run.execute is _no_spawn, "NO-SPAWN stub still in place at exit")
print(f"\n{'OK' if not failures else f'{failures} FAILED'}")
sys.exit(1 if failures else 0)
