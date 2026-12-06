# Maintainer reference

## Repository layout

- [`sys-host/skills/sys-host/SKILL.md`](../sys-host/skills/sys-host/SKILL.md)
  defines the workflow and host administration rules. The [host
  notes](../sys-host/skills/sys-host/references/host-notes.md) cover
  platform-specific diagnostics.
- [`host_facts.py`](../sys-host/skills/sys-host/scripts/host_facts.py)
  collects host facts as JSON using only the Python standard library. The header
  records the source revision from `sys_agent`.
- [`run.py`](../sys-host/skills/sys-host/scripts/run.py)
  provides the POSIX command runner. It enforces timeouts, terminates the
  process group on timeout or interrupt, caps output capture per stream, and
  returns JSON with clipped output. It checks the decoded command against the
  deny list before execution. Exit code 125 indicates a capture limit and 126
  indicates a denied command.
- [`sys-host/hooks/deny_hook.py`](../sys-host/hooks/deny_hook.py) imports the
  runner’s deny check. [The hook configuration](../sys-host/hooks/hooks.json)
  registers it for `PreToolUse` on Bash. The hook also checks literal commands
  in `sh -c`, `ssh host <command>`, and `run.py` wrappers.
- [`sys-host/hooks/update_check.py`](../sys-host/hooks/update_check.py) runs
  at `SessionStart` (matcher `startup`). It compares the installed manifest's
  `version` with the one on GitHub `main` (raw.githubusercontent.com, at most
  once per 24 hours, cached in `~/.config/sys_skill/update-check.json`, 3 s
  timeout) and prints a `systemMessage` notice when GitHub is newer. It is
  silent on any failure, skips development checkouts (a `.git` beside the
  plugin folder) and installs from any marketplace other than `sys-skill`
  (such as the Claude plugin directory, which delivers its own updates), and honours `SYS_UPDATE_CHECK=off`. `--status` prints the
  result for debugging.
- [`sys-host/.claude-plugin/icon.png`](../sys-host/.claude-plugin/icon.png)
  is the directory listing icon (1024 px PNG), rendered from
  [`docs/icon.svg`](icon.svg). The directory keeps the first icon submitted,
  so later changes do not update the listing.
- The [Claude Code manifest](../sys-host/.claude-plugin/plugin.json) and [Codex
  manifest](../sys-host/.codex-plugin/plugin.json) live under `sys-host/`. Their
  marketplace manifests are at
  [`.claude-plugin/marketplace.json`](../.claude-plugin/marketplace.json) and
  [`.agents/plugins/marketplace.json`](../.agents/plugins/marketplace.json).

The collector and runner are vendored from
[`sys_agent`](https://github.com/mikeoc61/sys_agent). Re-sync their
corresponding sections by hand when upstream changes. The runner adds a CLI and
process-group teardown on `SIGTERM` and `SIGHUP`.

## Development installs

From a Claude Code session on version 2.1.275 or later, you can also install
with `/plugin install sys-host --marketplace mikeoc61/sys_skill`.

For local Claude Code development, run this from the repository root to load the
plugin as `sys-host@skills-dir`. Use one installation method at a time to avoid
duplicate hook runs.

```bash
ln -s "$PWD/sys-host" ~/.claude/skills/sys-host
```

Codex uses the plugin’s `skills/` directory and looks for `<name>/SKILL.md`
within it. The installed skill appears as `sys-host:sys-host`. Codex uses its
own plugin cache at `~/.codex/plugins/cache/sys-skill/sys-host/<version>`.
Reinstall the plugin or bump the version to pick up local edits.

## Tests

Run from the repository root.

```bash
python3 -B tests/test_deny.py
python3 -B tests/test_audit.py
python3 -B tests/test_update.py
```

The tests stub command execution and use isolated audit paths. The deny-list
tests include mutation checks.

## Releasing

Users get a change only after the version goes up: Claude Code compares
versions before updating, and the update check compares versions to decide
whether to show its notice.

1. Bump `version` in both
   [`.claude-plugin/plugin.json`](../sys-host/.claude-plugin/plugin.json) and
   [`.codex-plugin/plugin.json`](../sys-host/.codex-plugin/plugin.json);
   `tests/test_update.py` fails if they differ.
2. Run the tests, commit, and push to `main`. Optionally tag the commit
   (`git tag v0.2.1 && git push --tags`).
3. Run `claude plugin validate sys-host --profile directory`. A
   directory-listed version also needs the portal's review before it reaches
   directory users.
4. If `hooks.json` changed, Codex users must trust the hooks again in
   `/hooks`; say so in the release notes.

## Audit log reference

The runner and hook append JSON lines to `~/.config/sys_skill/audit.log` on the
host where the event happened. The default directory is created on first use.
Each record includes `command` and `via` (`run.py` or `hook`).

- The runner writes `run` records with `returncode` and `truncated`, plus `note`
  when interrupted. It writes `deny` records with a `reason`.
- The hook writes `deny` records with `reason`, `session_id`, and `cwd`. Allowed
  shell calls that bypass the runner do not produce a record.
- The format follows the audit log in `sys_agent`’s
  `docs/technical-reference.md`. Client approvals happen outside the plugin, so
  the log omits approval actions and model or provider fields.

Set `SYS_AUDIT_LOG` to a path to override the default, or to `off` to turn off
logging. `SYS_AUDIT_BODY=on` includes up to 8,000 characters per captured output
stream in runner records. For SSH commands, apply these settings on the host
running `run.py`. `run.py --no-audit` skips the record for a single invocation.
The log has no built-in rotation.

To list blocks in the default log, run this on the machine that recorded them.

```bash
jq 'select(.action == "deny")' ~/.config/sys_skill/audit.log
```

## Compatibility and verification

- The collector’s stable keys matched `sys_agent` on macOS and on a Raspberry Pi
  over SSH. The collector ran under Python 3.9 and 3.11.
- The runner’s core implementation and deny list matched `sys_agent` v1.32.0.
  Checks on macOS and a Raspberry Pi covered exit codes, output clipping and
  capture limits, timeouts, and process-group teardown. Local checks used Python
  3.9 and 3.15.
- Claude Code 2.1.311 was verified with direct and wrapped shell calls. The hook
  wrote a deny record on macOS, and the runner wrote a run record on the
  Raspberry Pi.
- Codex was verified with codex-cli 0.171.0-alpha bundled in ChatGPT.app 26.1120
  and Homebrew codex-cli 0.174.0. Both shared `~/.codex`, including plugin
  installation and hook trust. Codex sent `PreToolUse` events with `tool_name`
  set to `Bash` and `tool_input.command` as a string, expanded
  `CLAUDE_PLUGIN_ROOT`, and honored the hook’s deny response. A local test also
  confirmed that Codex recorded the session ID on a denied call.
- Codex stores hook trust under `[hooks.state]` in `~/.codex/config.toml`. The
  hash covers the expanded `hooks.json` entry, so a changed entry requires
  renewed trust after reinstall. Changes to `deny_hook.py` can take effect
  without another trust prompt. Review script changes before upgrading.
- The Codex hook checks the initial shell invocation. Later input sent with
  `write_stdin` and tool paths that bypass `PreToolUse` fall outside that check.
  The runner checks commands independently of the client hook.
