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
- `sys-host/references/host-notes.md`: domain notes loaded on demand.

## Install (Claude Code)

```bash
ln -s ~/projects/sys_skill/sys-host ~/.claude/skills/sys-host
```

## Status

- Collector verified identical to sys_agent's `gather_host_facts()` (stable
  keys) on the M3 Mac and on myhost over ssh; runs under Python 3.9 and 3.11.
- Not yet carried over: the command runner (timeouts, process-group
  teardown, output caps), the deny-list (planned as a Claude Code
  `PreToolUse` hook), and the audit log.
- Codex: skill directory and hook support not yet verified.
