# sys_skill

Host-administration skill for agent sessions (Claude Code, and other hosts
that load `SKILL.md` skills), built from what sys_agent learned. The host
session supplies the model and tool calling; this skill supplies host
facts and field-tested rules.

## Layout

- `sys-host/SKILL.md`: workflow and rules.
- `sys-host/scripts/host_facts.py`: stdlib collector (Python 3.9+), prints
  JSON. Copied from sys_agent's "Host fact-gathering" section; the header
  names the sys_agent revision it came from.
- `sys-host/scripts/run.py`: command runner (Python 3.9+, POSIX). Copied
  from sys_agent's `execute()` and helpers: timeout, process-group
  teardown, per-stream capture cap (exit 125), middle-cut output, JSON
  result. Adds a CLI and SIGTERM/SIGHUP teardown. Also carries sys_agent's
  hard-deny list (`is_denied()` and its tables), checked on the decoded
  command before anything runs (exit 126).
- `sys-host/hooks/deny_hook.py` + `hooks/hooks.json`: Claude Code
  `PreToolUse` hook on Bash applying the same `is_denied()` (imported from
  run.py), also looking inside `sh -c`, `ssh host <cmd>` and
  `run.py -- / --b64 <literal>` wrappers.
- `sys-host/.claude-plugin/plugin.json`: makes `sys-host/` a plugin whose
  root is also its skill (`"skills": ["./"]`).
- `tests/test_deny.py`: deny-list tests (NO-SPAWN: `execute()` is stubbed;
  includes mutation checks). Run `python3 -B tests/test_deny.py`.
- `sys-host/references/host-notes.md`: domain notes loaded on demand.

## Install (Claude Code)

```bash
ln -s ~/projects/sys_skill/sys-host ~/.claude/skills/sys-host
```

Because `sys-host/` has a `.claude-plugin/plugin.json`, Claude Code loads
the link as the plugin `sys-host@skills-dir` (skill plus deny hook) in new
sessions, or after `/reload-plugins`. The hook then applies to every Bash
call in every session, not only host tasks. Disable it with
`claude plugin disable sys-host@skills-dir`.

## Status

- Collector verified identical to sys_agent's `gather_host_facts()` (stable
  keys) on the M3 Mac and on myhost over ssh; runs under Python 3.9 and 3.11.
- Runner copy verified identical to sys_agent v1.32.0's `CmdResult`,
  `_terminate_group`, `_decode_output` and `execute()`; tested locally
  (Python 3.9 and 3.15) and on myhost over ssh: exit codes, clipping,
  output cap, timeout and SIGTERM both leave no processes behind.
- Deny list copied verbatim from sys_agent v1.32.0 (`_FORKBOMB_RE`,
  `_DENY_*`, `_deny_*`, `is_denied()`); `tests/test_deny.py` passes.
  Hook confirmed live in Claude Code 2.1.311 (direct, `bash -c` and
  `ssh` forms blocked; ordinary commands unaffected).
- Not yet carried over: the audit log.
- Both scripts are copies: re-sync by hand when the matching sys_agent
  sections change.
- Codex: skill directory and hook support not yet verified.
