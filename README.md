# sys_skill

`sys-host` helps Claude Code and Codex diagnose and administer Linux and macOS
machines, locally or over SSH. It identifies the host first so it can choose
commands that fit the operating system and available tools. It starts with
read-only diagnostics and makes changes when you ask.

## Install

You need Python 3.9 or later on the machine running the agent. For remote tasks,
you also need working SSH access and Python 3.9 or later on the remote host.

### Claude Code

```bash
claude plugin marketplace add mikeoc61/sys_skill
claude plugin install sys-host@sys-skill
```

Start a new session or run `/reload-plugins` to load the skill and its shell
hook. While the plugin is enabled, the hook checks every Bash call, including
calls outside host tasks.

### Codex

```bash
codex plugin marketplace add mikeoc61/sys_skill
codex plugin add sys-host@sys-skill
```

Open `/hooks` in Codex and trust the plugin’s hook to activate shell checks. It
may appear as **Unnamed hook** before trust and **sys-host deny-list check**
afterward.

## Try it

> Use the `sys-host` skill to check disk usage on this machine and tell me which filesystem is closest to full.

The agent identifies the host, checks current filesystem usage, and summarizes
what it finds. For a remote machine, use an SSH hostname or alias you can
already connect to.

> Use the `sys-host` skill to check disk usage on `my-server` over SSH.

You can also ask about failed services, memory pressure, or disk health. See the
[skill workflow](sys-host/skills/sys-host/SKILL.md) for more about how it
handles host tasks.

## Shell checks and audit log

The plugin’s shell hook and the skill’s command runner block common destructive
commands, such as formatting a disk. The runner performs its own checks whenever
the skill uses it. Shell hook coverage depends on the client and how it runs
commands.

The audit log is stored at `~/.config/sys_skill/audit.log` on the machine where
the event happened. The runner records commands it runs or blocks, including
remote commands on the remote machine. The shell hook records only the calls it
blocks, on the machine running the agent. Records include command text. Set
`SYS_AUDIT_BODY=on` to also capture runner output, which can contain sensitive
data. See [audit settings](docs/maintenance.md#audit-log-reference) for details.

## Troubleshooting

- **The skill is missing in Claude Code.** Start a new session or run
  `/reload-plugins`.
- **You want to disable the Claude Code plugin and hook.** Run
  `claude plugin disable sys-host@sys-skill`.
- **Codex still shows an old version.** Run
  `codex plugin add sys-host@sys-skill` again to refresh the cached copy. If the
  hook configuration changed, open `/hooks` and trust it again.
- **A diagnostic command fails in Codex.** Its sandbox can block commands such
  as `ps`, `top`, and `pmset -g therm`. If your session supports approval, the
  agent can ask to run the diagnostic outside the sandbox. You can also run the
  command in your terminal and share its output.

## Development and license

See the [maintainer reference](docs/maintenance.md) for the repository layout,
local plugin setup, tests, and client compatibility notes.

The host fact collector, command runner, and deny list come from
[sys_agent](https://github.com/mikeoc61/sys_agent). This project is distributed
under the [MIT license](LICENSE).
