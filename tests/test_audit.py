#!/usr/bin/env python3
"""Audit-log tests for sys-host: records written by run.py and by the hook.

NO-SPAWN invariant (from sys_agent): run.py's execute() is replaced by a
stub for the whole run and never restored, so no command here, denied or
not, reaches a real subprocess. The hook runs as a subprocess (it spawns
nothing itself). The log goes to a temporary directory, never the real one.

Usage: python3 tests/test_audit.py      exit 0 when every check passes
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "sys-host", "skills", "sys-host", "scripts")
HOOK = os.path.join(ROOT, "sys-host", "hooks", "deny_hook.py")
sys.path[:0] = [SCRIPTS]
sys.dont_write_bytecode = True

TMP = tempfile.mkdtemp(prefix="sys_skill_audit_test.")
LOG = os.path.join(TMP, "sub", "audit.log")     # parent dir must be created
os.environ["SYS_AUDIT_LOG"] = LOG
os.environ.pop("SYS_AUDIT_BODY", None)

import run  # noqa: E402

SPAWNED: list[str] = []
STUB_OUT = {"value": "stub out\n"}


def _no_spawn(cmd: str) -> run.CmdResult:
    SPAWNED.append(cmd)
    if cmd == "STUB_INTERRUPT":
        raise KeyboardInterrupt
    return run.CmdResult(cmd, 0, STUB_OUT["value"], "stub err\n")


run.execute = _no_spawn
failures = 0


def ok(cond: bool, label: str) -> None:
    global failures
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        failures += 1


def records() -> list[dict]:
    try:
        with open(LOG, encoding="utf-8") as f:
            return [json.loads(line) for line in f]
    except FileNotFoundError:
        return []


def reset() -> None:
    with contextlib.suppress(FileNotFoundError):
        os.remove(LOG)
    SPAWNED.clear()


def run_main(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = run.main(argv)
    return rc, out.getvalue(), err.getvalue()


# --- run.py: allowed command -------------------------------------------------
reset()
rc, out, _ = run_main(["--", "uptime"])
recs = records()
r = recs[0] if recs else {}
ok(rc == 0 and len(recs) == 1, "run: one record per command")
ok(list(r)[:5] == ["ts", "host", "via", "action", "command"],
   f"run: field order {list(r)[:5]}")
ok(r.get("via") == "run.py" and r.get("action") == "run"
   and r.get("command") == "uptime" and r.get("returncode") == 0
   and r.get("truncated") is False, "run: via/action/command/returncode/truncated")
ok(r.get("ts", "").endswith("Z") and len(r.get("ts", "")) == 20, "run: UTC ts")
ok(r.get("host") == run.platform.node(), "run: host is this node")
ok("stdout" not in r and "stderr" not in r and "note" not in r
   and "reason" not in r, "run: no bodies by default, no empty fields")
ok(json.loads(out)["stdout"] == "stub out\n", "run: tool payload unchanged")

# --- bodies opt-in, capped; truncation recorded ------------------------------
reset()
os.environ["SYS_AUDIT_BODY"] = "on"
STUB_OUT["value"] = "x" * 20000
run_main(["--", "journalctl -n 100000"])
del os.environ["SYS_AUDIT_BODY"]
STUB_OUT["value"] = "stub out\n"
r = (records() or [{}])[0]
ok(r.get("truncated") is True, "body: truncated recorded")
ok(len(r.get("stdout", "")) == run.OUTPUT_MAX_CHARS
   and r.get("stderr") == "stub err\n", "body: SYS_AUDIT_BODY=on adds capped bodies")

# --- deny ------------------------------------------------------------------
reset()
rc, _, _ = run_main(["--b64", base64.b64encode(b"sudo rm -rf /").decode()])
r = (records() or [{}])[0]
ok(rc == 126 and not SPAWNED and r.get("action") == "deny"
   and r.get("command") == "sudo rm -rf /" and "filesystem root" in r.get("reason", "")
   and "returncode" not in r, "deny: decoded command and reason, nothing spawned")

# --- interrupted --------------------------------------------------------------
reset()
rc, _, _ = run_main(["--", "STUB_INTERRUPT"])
r = (records() or [{}])[0]
ok(rc == 130 and r.get("returncode") == 130
   and r.get("note", "").startswith("interrupted"), "interrupt: note recorded")

# --- opting out ---------------------------------------------------------------
reset()
run_main(["--no-audit", "--", "uptime"])
run_main(["--no-audit", "--", "rm -rf /"])
ok(records() == [] and SPAWNED == ["uptime"], "--no-audit: nothing written")
reset()
os.environ["SYS_AUDIT_LOG"] = "off"
run_main(["--", "uptime"])
os.environ["SYS_AUDIT_LOG"] = LOG
ok(records() == [], "SYS_AUDIT_LOG=off: nothing written")

# --- write failure is non-fatal -------------------------------------------------
reset()
os.environ["SYS_AUDIT_LOG"] = "/dev/null/cannot/audit.log"
rc, out, err = run_main(["--", "uptime"])
os.environ["SYS_AUDIT_LOG"] = LOG
ok(rc == 0 and json.loads(out)["returncode"] == 0 and "audit: write failed" in err,
   "write failure: result unaffected, one stderr line")

# --- appends, one line each ---------------------------------------------------
reset()
for c in ("uptime", "df -h", "rm -rf /"):
    run_main(["--", c])
ok([x["action"] for x in records()] == ["run", "run", "deny"], "appends in order")


# --- hook: logs denies only ---------------------------------------------------
def hook(cmd: str) -> str:
    event = {"tool_name": "Bash", "tool_input": {"command": cmd},
             "session_id": "test-session", "cwd": "/somewhere"}
    return subprocess.run([sys.executable, "-B", HOOK], input=json.dumps(event),
                          capture_output=True, text=True, timeout=10).stdout


reset()
out = hook("ssh myhost 'sudo rm -rf /'")
hook("uptime")
recs = records()
r = recs[0] if recs else {}
ok('"deny"' in out and len(recs) == 1, "hook: one record for the block, none for uptime")
ok(r.get("via") == "hook" and r.get("action") == "deny"
   and r.get("command") == "ssh myhost 'sudo rm -rf /'"
   and r.get("session_id") == "test-session" and r.get("cwd") == "/somewhere"
   and "filesystem root" in r.get("reason", ""), "hook: record fields")
reset()
env = dict(os.environ, SYS_AUDIT_LOG="/dev/null/cannot/audit.log")
p = subprocess.run([sys.executable, "-B", HOOK], env=env, capture_output=True,
                   text=True, timeout=10, input=json.dumps(
                       {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}))
ok(p.returncode == 0 and '"permissionDecision": "deny"' in p.stdout,
   "hook: still blocks when the audit write fails")

ok(run.execute is _no_spawn, "NO-SPAWN stub still in place at exit")
print(f"\n{'OK' if not failures else f'{failures} FAILED'}  (log dir {TMP})")
sys.exit(1 if failures else 0)
