# sys_skill

`sys-host` helps Claude Code and Codex diagnose and administer Linux and macOS
machines, locally or over SSH. It identifies the host first so it can choose
commands that fit the operating system and available tools. It starts with
read-only diagnostics and makes changes when you ask.

In both tools, `sys-host` is a **plugin** (installed as `sys-host@sys-skill`)
made of a **skill** (`sys-host:sys-host`: the instructions, scripts and notes
the agent follows) and a **hook** (the deny check run before each Bash call).

## Why use it

Claude Code and Codex can already run shell commands. `sys-host` adds what
they lack about running them on a real machine, drawn from
[sys_agent](https://github.com/mikeoc61/sys_agent), a standalone host-aware
shell agent:

- **Right command the first time.** A one-second snapshot of the OS, init
  system, installed tools, disks and hardware means the agent does not
  guess at package managers, service names or flags, locally or over SSH.
- **Commands that cannot hang or flood the session.** The runner closes
  stdin (a password prompt fails instead of waiting), enforces a timeout,
  stops the whole process group on the remote host as well as locally, and
  caps output so a large log does not fill the agent's context.
- **Field-tested judgement.** Notes on reading macOS memory pressure,
  SMART and NVMe health, Raspberry Pi throttling, systemd scope and more,
  plus rules against common mistakes: calling memory healthy from the free
  percentage, clearing caches as a speed fix, retrying sudo without a
  terminal, or claiming a sensor is absent without checking.
- **A guard that does not depend on permission settings.** A hard-deny
  list (recursive delete or chmod of `/`, `mkfs`, `dd` onto a disk, fork
  bombs) is checked before Bash runs, even inside `bash -c` or `ssh host
  ...`, and every block is logged.
- **A record on each host.** The runner appends what it ran to an audit
  log on the machine where it ran.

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

Open `/hooks` in Codex and trust the plugin’s two hooks: the shell check
(**sys-host deny-list check**) and the update check (**sys-host update
check**). Before trust they may appear as **Unnamed hook**.

## Updates

When a session starts, the plugin checks GitHub at most once a day and, if a
newer version exists, shows a one-line notice with the update commands. The
request carries nothing from your machine; set `SYS_UPDATE_CHECK=off` to turn
it off. To update by hand:

```bash
claude plugin marketplace update sys-skill
claude plugin update sys-host@sys-skill
```

```bash
codex plugin marketplace upgrade sys-skill
codex plugin add sys-host@sys-skill
```

Then restart Claude Code or start a new Codex session.

## Try it

> Use the `sys-host` skill to check disk usage on this machine and tell me which filesystem is closest to full.

The agent identifies the host, checks current filesystem usage, and summarizes
what it finds. For a remote machine, use an SSH hostname or alias you can
already connect to.

> Use the `sys-host` skill to check disk usage on `my-server` over SSH.

You can also ask about failed services, memory pressure, or disk health. See the
[skill workflow](sys-host/skills/sys-host/SKILL.md) for more about how it
handles host tasks.

## What it runs and sends

- **Shell hook (every Bash call).** Before each Bash call, the agent runs
  `hooks/deny_hook.py` locally. It reads the command text, blocks commands on
  the hard-deny list, and logs only those blocks. It changes nothing else and
  sends nothing over the network.
- **Update check (session start).** `hooks/update_check.py` fetches this
  plugin's `plugin.json` from `raw.githubusercontent.com` at most once a day.
  The request sends no data from your machine. The plugin checks only installs
  from the `sys-skill` marketplace and runs silently on failure.
  `SYS_UPDATE_CHECK=off` turns it off.
- **Skill scripts (when the agent uses the skill).** `host_facts.py` reads host
  facts locally, such as the OS, tools, disks and hardware. `run.py` runs the
  commands the agent chooses, locally or through your own `ssh`. Both scripts
  run only on the machine or host you target and never contact any other
  service.
- **Files written.** The plugin writes `~/.config/sys_skill/audit.log`, plus
  `update-check.json` in the same directory. It writes nothing else.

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
  `codex plugin marketplace upgrade sys-skill`, then
  `codex plugin add sys-host@sys-skill`. If the hook configuration changed,
  open `/hooks` and trust it again.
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
