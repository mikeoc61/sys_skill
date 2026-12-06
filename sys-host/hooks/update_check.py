#!/usr/bin/env python3
"""SessionStart hook: tell the user when GitHub has a newer sys-host.

The installed version comes from this plugin's own manifest; the latest one
from the same manifest on GitHub main. When GitHub's is higher, the hook
prints a one-line notice (systemMessage, shown to the user) with the update
commands for the agent it runs under, and the same line as context so the
model can mention it if asked. Both Claude Code and Codex read this output.

Like sys_agent's startup check, it never gets in the way: at most one
request per CHECK_INTERVAL (the answer is cached in
~/.config/sys_skill/update-check.json), a short timeout, and silence on any
failure. SYS_UPDATE_CHECK=off turns it off. The request carries nothing
from the host. A plugin run from a git checkout (the development symlink)
is skipped: its owner updates it with git. So is an install from any
marketplace other than sys-skill (the Claude plugin directory, say): that
marketplace delivers its own updates, and these commands would not apply.

Usage: update_check.py            (reads the hook event on stdin)
       update_check.py --status   (prints the result, for debugging)
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.request

REPO = "mikeoc61/sys_skill"
BRANCH = "main"
MARKETPLACE = "sys-skill"
MANIFEST = "sys-host/.claude-plugin/plugin.json"
LATEST_URL = f"https://raw.githubusercontent.com/{REPO}/{BRANCH}/{MANIFEST}"
CHECK_INTERVAL = 24 * 3600          # seconds between network checks
HTTP_TIMEOUT = 3.0
CACHE_DEFAULT = "~/.config/sys_skill/update-check.json"
OFF_VALUES = frozenset(("off", "0", "false", "no"))

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

UPDATE_STEPS = {
    "claude": ("claude plugin marketplace update sys-skill && "
               "claude plugin update sys-host@sys-skill, then restart"),
    "codex": ("codex plugin marketplace upgrade sys-skill && "
              "codex plugin add sys-host@sys-skill, then start a new session"),
}


def _version_tuple(v: str) -> tuple[int, ...]:
    """'0.2.0' -> (0, 2, 0). Raises ValueError on anything else."""
    parts = tuple(int(p) for p in v.strip().split("."))
    if not parts:
        raise ValueError(v)
    return parts


def installed_version(root: str = ROOT) -> str:
    with open(os.path.join(root, ".claude-plugin", "plugin.json"),
              encoding="utf-8") as f:
        return json.load(f)["version"]


def fetch_latest() -> str:
    req = urllib.request.Request(LATEST_URL,
                                 headers={"User-Agent": "sys-host-update-check"})
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8"))["version"]


def _cache_path() -> str:
    return os.path.expanduser(os.environ.get("SYS_UPDATE_CACHE", CACHE_DEFAULT))


def latest_version(now: float | None = None) -> str:
    """GitHub's version, from the cache when it is fresh. A failed fetch
    raises; it is not cached, so the next session tries again."""
    now = time.time() if now is None else now
    path = _cache_path()
    try:
        with open(path, encoding="utf-8") as f:
            cached = json.load(f)
        if 0 <= now - float(cached["checked"]) < CHECK_INTERVAL:
            return str(cached["latest"])
    except (OSError, ValueError, KeyError, TypeError):
        pass
    latest = fetch_latest()
    _version_tuple(latest)              # do not cache garbage
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"checked": now, "latest": latest}, f)
        os.replace(tmp, path)
    except OSError:
        pass
    return latest


def agent_kind(root: str = ROOT) -> str:
    """'codex' when installed in Codex's plugin cache, else 'claude'."""
    return "codex" if f"{os.sep}.codex{os.sep}" in os.path.realpath(root) else "claude"


def is_dev_checkout(root: str = ROOT) -> bool:
    return os.path.exists(os.path.join(os.path.dirname(os.path.realpath(root)), ".git"))


def from_own_marketplace(root: str = ROOT) -> bool:
    """True when installed from the sys-skill marketplace: both agents cache
    plugins at .../cache/<marketplace>/<plugin>/<version>."""
    return os.path.basename(
        os.path.dirname(os.path.dirname(os.path.realpath(root)))) == MARKETPLACE


def notice(root: str = ROOT) -> str | None:
    """The update notice, or None (up to date, skipped, or check failed)."""
    if os.environ.get("SYS_UPDATE_CHECK", "on").strip().lower() in OFF_VALUES:
        return None
    if is_dev_checkout(root) or not from_own_marketplace(root):
        return None
    have = installed_version(root)
    latest = latest_version()
    if _version_tuple(latest) <= _version_tuple(have):
        return None
    return (f"sys-host {latest} is available (installed: {have}). "
            f"Update: {UPDATE_STEPS[agent_kind(root)]}.")


def main(argv: list[str]) -> int:
    if argv[1:] == ["--status"]:
        try:
            print(notice() or "no update notice (up to date, skipped or off)")
        except Exception as e:              # noqa: BLE001
            print(f"check failed: {type(e).__name__}: {e}")
        return 0
    try:
        sys.stdin.read()                    # the event; nothing in it is needed
        msg = notice(ROOT)
    except Exception:                       # noqa: BLE001
        return 0                            # silent: never disturb a session
    if msg:
        json.dump({"systemMessage": msg,
                   "hookSpecificOutput": {"hookEventName": "SessionStart",
                                          "additionalContext": msg}},
                  sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
