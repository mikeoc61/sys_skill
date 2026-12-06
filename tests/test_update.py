#!/usr/bin/env python3
"""Tests for the sys-host update-check hook and the release manifests.

No network: update_check.fetch_latest is replaced by a stub for the whole
run, and the cache lives in a temporary directory. Plugin roots are fake
directories laid out like Claude Code's and Codex's plugin caches.

Usage: python3 tests/test_update.py     exit 0 when every check passes
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGIN = os.path.join(ROOT, "sys-host")
HOOK = os.path.join(PLUGIN, "hooks", "update_check.py")
sys.path[:0] = [os.path.dirname(HOOK)]
sys.dont_write_bytecode = True

TMP = tempfile.mkdtemp(prefix="sys_skill_update_test.")
CACHE = os.path.join(TMP, "cfg", "update-check.json")
os.environ["SYS_UPDATE_CACHE"] = CACHE
os.environ.pop("SYS_UPDATE_CHECK", None)

import update_check as u  # noqa: E402

FETCHES: list[str] = []
REMOTE = {"version": "0.2.0", "fail": False}


def _stub_fetch() -> str:
    FETCHES.append(REMOTE["version"])
    if REMOTE["fail"]:
        raise OSError("network down (stub)")
    return REMOTE["version"]


u.fetch_latest = _stub_fetch
failures = 0


def ok(cond: bool, label: str) -> None:
    global failures
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        failures += 1


def fake_root(*parts: str, version: str = "0.1.0") -> str:
    root = os.path.join(TMP, *parts)
    os.makedirs(os.path.join(root, ".claude-plugin"), exist_ok=True)
    with open(os.path.join(root, ".claude-plugin", "plugin.json"), "w") as f:
        json.dump({"name": "sys-host", "version": version}, f)
    return root


@contextlib.contextmanager
def stdin_from(text: str):
    saved, sys.stdin = sys.stdin, io.StringIO(text)
    try:
        yield
    finally:
        sys.stdin = saved


def reset(version: str = "0.2.0", fail: bool = False) -> None:
    with contextlib.suppress(FileNotFoundError):
        os.remove(CACHE)
    FETCHES.clear()
    REMOTE.update(version=version, fail=fail)


CLAUDE = fake_root(".claude", "plugins", "cache", "sys-skill", "sys-host", "0.1.0")
CODEX = fake_root(".codex", "plugins", "cache", "sys-skill", "sys-host", "0.1.0")
def mkt_root(name: str, version: str, marketplace: str = "sys-skill") -> str:
    return fake_root(name, "plugins", "cache", marketplace, "sys-host", version,
                     version=version)


CURRENT = mkt_root("current", "0.2.0")
DIRECTORY = mkt_root("directory", "0.1.0", marketplace="claude-plugins-official")
DEV = fake_root("checkout", "sys-host")
os.makedirs(os.path.join(TMP, "checkout", ".git"))

# --- notices ----------------------------------------------------------------
reset()
m = u.notice(CLAUDE) or ""
ok("0.2.0 is available (installed: 0.1.0)" in m and "claude plugin update" in m,
   f"claude: notice with claude steps: {m!r}")
m = u.notice(CODEX) or ""
ok("codex plugin add" in m and "claude plugin" not in m, "codex: notice with codex steps")
ok(len(FETCHES) == 1, "cache: second session within a day does not fetch")
ok(u.notice(CURRENT) is None, "up to date: no notice")
reset("0.10.0")
ok(u.notice(mkt_root("v9", "0.9.0")) is not None,
   "versions compare numerically (0.10.0 > 0.9.0)")
reset("0.1.0")
ok(u.notice(mkt_root("newer", "0.2.0")) is None, "installed newer than GitHub: silent")

# --- skipped or failing -------------------------------------------------------
reset()
ok(u.notice(DEV) is None and FETCHES == [], "dev checkout: skipped without fetching")
ok(u.notice(DIRECTORY) is None and FETCHES == [],
   "other marketplace (directory install): skipped without fetching")
os.environ["SYS_UPDATE_CHECK"] = "off"
ok(u.notice(CLAUDE) is None and FETCHES == [], "SYS_UPDATE_CHECK=off: skipped")
del os.environ["SYS_UPDATE_CHECK"]
reset(fail=True)
try:
    u.notice(CLAUDE)
    ok(False, "fetch failure raises inside notice()")
except OSError:
    ok(not os.path.exists(CACHE), "fetch failure is not cached")
reset("garbage")
try:
    u.notice(CLAUDE)
    ok(False, "bad remote version raises")
except ValueError:
    ok(not os.path.exists(CACHE), "bad remote version is not cached")

# --- cache expiry --------------------------------------------------------------
reset()
os.makedirs(os.path.dirname(CACHE), exist_ok=True)
with open(CACHE, "w") as f:
    json.dump({"checked": 0, "latest": "0.1.0"}, f)
ok(u.latest_version() == "0.2.0" and len(FETCHES) == 1, "stale cache: fetched again")
with open(CACHE, "w") as f:
    f.write("not json")
FETCHES.clear()
ok(u.latest_version() == "0.2.0" and len(FETCHES) == 1, "corrupt cache: fetched again")

# --- hook output (main in-process; the stub stays in place) -------------------
reset()
u.ROOT = CLAUDE
out = io.StringIO()
with contextlib.redirect_stdout(out), stdin_from("{}"):
    rc = u.main(["update_check.py"])
try:
    o = json.loads(out.getvalue())
    ok(rc == 0 and "0.2.0" in o["systemMessage"]
       and o["hookSpecificOutput"]["hookEventName"] == "SessionStart"
       and o["hookSpecificOutput"]["additionalContext"] == o["systemMessage"],
       "hook output: systemMessage + SessionStart additionalContext")
except (ValueError, KeyError) as e:
    ok(False, f"hook output parses ({e}): {out.getvalue()!r}")
reset(fail=True)
out = io.StringIO()
with contextlib.redirect_stdout(out), stdin_from("{}"):
    rc = u.main(["update_check.py"])
ok(rc == 0 and out.getvalue() == "", "hook: silent and exit 0 when the check fails")

# --- the real hook as a subprocess, checks off (no network) --------------------
p = subprocess.run([sys.executable, "-B", HOOK], input="{}", capture_output=True,
                   text=True, timeout=10,
                   env=dict(os.environ, SYS_UPDATE_CHECK="off"))
ok(p.returncode == 0 and p.stdout == "", "subprocess: runs, silent when off")

# --- release manifests ----------------------------------------------------------
with open(os.path.join(PLUGIN, ".claude-plugin", "plugin.json")) as f:
    cv = json.load(f)["version"]
with open(os.path.join(PLUGIN, ".codex-plugin", "plugin.json")) as f:
    xv = json.load(f)["version"]
ok(cv == xv, f"manifest versions match (claude {cv}, codex {xv})")
ok(u.MANIFEST == "sys-host/.claude-plugin/plugin.json"
   and os.path.exists(os.path.join(ROOT, u.MANIFEST)),
   "the hook fetches a manifest that exists in this repo")

print(f"\n{'OK' if not failures else f'{failures} FAILED'}")
sys.exit(1 if failures else 0)
