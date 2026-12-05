# sys_skill

Host-administration skill for agent sessions (Claude Code, Codex, and
other hosts that load `SKILL.md` skills), built from what
[sys_agent](https://github.com/mikeoc61/sys_agent) learned. sys_agent is a
standalone, single-file host-aware shell agent that works with several
model providers (OpenAI, Anthropic, DeepSeek); this repo carries its host
knowledge, command runner and deny list into agents you already use. The
host session supplies the model and tool calling; this skill supplies host
facts and field-tested rules.

## Layout

`sys-host/` is the plugin; the skill lives in `sys-host/skills/sys-host/`
(the `skills/<name>/SKILL.md` layout both Claude Code and Codex discover).

- `skills/sys-host/SKILL.md`: workflow and rules.
- `skills/sys-host/scripts/host_facts.py`: stdlib collector (Python 3.9+), prints
  JSON. Copied from sys_agent's "Host fact-gathering" section; the header
  names the sys_agent revision it came from.
- `skills/sys-host/scripts/run.py`: command runner (Python 3.9+, POSIX). Copied
  from sys_agent's `execute()` and helpers: timeout, process-group
  teardown, per-stream capture cap (exit 125), middle-cut output, JSON
  result. Adds a CLI and SIGTERM/SIGHUP teardown. Also carries sys_agent's
  hard-deny list (`is_denied()` and its tables), checked on the decoded
  command before anything runs (exit 126).
- `hooks/deny_hook.py` + `hooks/hooks.json`: Claude Code
  `PreToolUse` hook on Bash applying the same `is_denied()` (imported from
  run.py), also looking inside `sh -c`, `ssh host <cmd>` and
  `run.py -- / --b64 <literal>` wrappers.
- `.claude-plugin/plugin.json` and `.codex-plugin/plugin.json`: plugin
  manifests for Claude Code and Codex, both pointing at `skills/`. The
  marketplaces that list the plugin are at the repo root.
- `tests/test_deny.py`, `tests/test_audit.py` (repo root): deny-list and audit-log
  tests (NO-SPAWN: `execute()` is stubbed; deny tests include mutation
  checks; neither touches the real audit log). Run
  `python3 -B tests/test_deny.py` and `python3 -B tests/test_audit.py`.
- `skills/sys-host/references/host-notes.md`: domain notes loaded on demand.

## Install

Needs `python3` (3.9+) on the machine running the agent, and on any remote
host you point it at.

### Claude Code

```bash
claude plugin marketplace add mikeoc61/sys_skill
claude plugin install sys-host@sys-skill
```

Or, inside a session: `/plugin install sys-host --marketplace mikeoc61/sys_skill`
(Claude Code 2.1.275 or later). Start a new session or run `/reload-plugins`.
The plugin adds the skill and the deny hook; the hook applies to every
Bash call in every session, not only host tasks. Disable it with
`claude plugin disable sys-host@sys-skill`.

For development from a clone, link the plugin folder instead (it loads as
`sys-host@skills-dir`; do not install both ways at once, or the hook runs
twice):

```bash
ln -s "$PWD/sys-host" ~/.claude/skills/sys-host
```

### Codex

```bash
codex plugin marketplace add mikeoc61/sys_skill
codex plugin add sys-host@sys-skill
```

Then open `/hooks` in Codex and trust the sys-host hook; it does not run
until you do. Codex copies the plugin into its cache, so pick up a new
version by running `codex plugin add sys-host@sys-skill` again (and
re-trusting the hook if `hooks.json` changed).

## Audit log

One JSON line per event in `~/.config/sys_skill/audit.log` on the host
where it happened, in sys_agent's record format (see sys_agent's
`docs/technical-reference.md`, "Audit log"). Observability, not a control.

- run.py logs every command it handles: `action` `run` (with `returncode`,
  `truncated`, and `note` when interrupted) or `deny` (with `reason`). Run
  over ssh, it logs on the remote host, which creates
  `~/.config/sys_skill/` there on first use.
- The hook logs only the Bash calls it blocks (`deny`, with `reason`,
  `session_id`, `cwd`), on this machine. Ordinary Bash calls are not
  logged.
- Differences from sys_agent: no `provider`/`model` (the host agent's
  model is not visible here); a `via` field (`run.py` or `hook`); no
  `edit`/`skip`/`abort`, since approvals happen in the host agent.
- `SYS_AUDIT_LOG=<path>|off` and `SYS_AUDIT_BODY=on` (adds stdout/stderr
  capped at 8000 characters; they may carry secrets) work as in sys_agent.
  Environment variables do not cross ssh; `run.py --no-audit` skips one
  record. Not rotated; `jq 'select(.action=="deny")'` lists blocks.

## Status

- Collector verified identical to sys_agent's `gather_host_facts()` (stable
  keys) on macOS and on a Raspberry Pi over ssh; runs under Python 3.9 and 3.11.
- Runner copy verified identical to sys_agent v1.32.0's `CmdResult`,
  `_terminate_group`, `_decode_output` and `execute()`; tested locally
  (Python 3.9 and 3.15) and on a Raspberry Pi over ssh: exit codes, clipping,
  output cap, timeout and SIGTERM both leave no processes behind.
- Deny list copied verbatim from sys_agent v1.32.0 (`_FORKBOMB_RE`,
  `_DENY_*`, `_deny_*`, `is_denied()`); `tests/test_deny.py` passes.
  Hook confirmed live in Claude Code 2.1.311 (direct, `bash -c` and
  `ssh` forms blocked; ordinary commands unaffected).
- Audit log: `tests/test_audit.py` passes; confirmed live (hook deny
  record on the Mac, run.py `run` record on the Pi).
- Both scripts are copies: re-sync by hand when the matching sys_agent
  sections change.
- Codex (codex-cli 0.171.0-alpha bundled with ChatGPT.app 26.1120, and
  Homebrew codex-cli 0.174.0; both share `~/.codex`, so one install and
  one hook trust serve both):
  - Skill: loaded from the plugin's `skills/` folder, listed as
    `sys-host:sys-host`. Codex only finds skills in `<name>/SKILL.md`
    subfolders: with `"skills": "./"` and `SKILL.md` at the plugin root
    it silently loaded none. It does not read `~/.claude/skills`.
  - Sandbox: under Codex's `workspace-write` sandbox, `ps` and `top` fail
    with "operation not permitted" and `pmset -g therm` with an IOKit
    error; with sandbox approvals off Codex cannot ask to run them
    outside it.
  - Plugin: `sys-host/.codex-plugin/plugin.json` plus the marketplace
    at `.agents/plugins/marketplace.json` (repo root; Claude Code's is
    `.claude-plugin/marketplace.json`). See Install. Codex copies the plugin into
    `~/.codex/plugins/cache/sys-skill/sys-host/<version>`, so repo edits
    need a reinstall (or a version bump) to reach Codex.
  - Hook: verified. `deny_hook.py` and `hooks.json` work unchanged: Codex
    sends shell calls to `PreToolUse` as `tool_name` `Bash` with a string
    `tool_input.command`, honours the same `hookSpecificOutput` deny and
    sets `CLAUDE_PLUGIN_ROOT`. A harmless probe (`mkfs.sysskillprobe`)
    under `codex exec` was blocked ("hook: PreToolUse Blocked") and logged
    as a `deny` record with the Codex session id. The hook runs only after
    it is trusted in Codex's `/hooks`; the trust is saved in
    `~/.codex/config.toml` under `[hooks.state]` with content hashes. The
    hashes cover the `hooks.json` entry (with the plugin path expanded, so
    they differ between machines), not `deny_hook.py`: a changed
    `hooks.json` needs trusting again after a reinstall, but a changed
    script runs without asking. Review script changes before reinstalling
    or upgrading. `/hooks` labels
    the hook with its `statusMessage` ("sys-host deny-list check"), but
    only once it is trusted; before that it shows "Unnamed hook".
  - OpenAI's docs call hooks "a useful guardrail, not a complete
    enforcement boundary": input later written to a running command
    (`write_stdin`) is not checked again, and some tool paths may opt out.
  - run.py's own deny check and audit log work under Codex as anywhere,
    since they do not depend on the host agent.

## License

MIT. See [LICENSE](LICENSE). Scripts copied from
[sys_agent](https://github.com/mikeoc61/sys_agent) carry the same license.
