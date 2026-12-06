# sys-host

`sys-host` helps Claude Code and Codex diagnose and administer Linux and macOS
machines, locally or over SSH. It first collects host facts, including the OS,
init system, available tools, disks and hardware, so the agent can choose
commands that fit the machine. It starts with read-only diagnostics and makes
changes only when you ask. Its runner applies a timeout, closes stdin, caps
output and refuses hard-denied commands.

## Contents

- **Skill** (`skills/sys-host`): the workflow, field notes on macOS, Linux and
  Raspberry Pi diagnostics, `host_facts.py` and `run.py`.
- **Shell hook** (`hooks/deny_hook.py`, PreToolUse on Bash): blocks commands
  on the hard-deny list, such as recursive delete of `/`, `mkfs`, `dd` onto a
  disk, and fork bombs, including when they are wrapped in `sh -c` or `ssh`.
  Before each Bash call, the agent runs the hook locally, and the hook logs only
  blocked commands.
- **Update check** (`hooks/update_check.py`, SessionStart): fetches this
  plugin's manifest from `raw.githubusercontent.com` at most once a day and
  sends no data from your machine. It runs only for installs from the
  `sys-skill` marketplace. Set `SYS_UPDATE_CHECK=off` to turn it off.

The plugin writes only `~/.config/sys_skill/audit.log` and
`~/.config/sys_skill/update-check.json`. It has no other network access, apart
from SSH to hosts you name.

Install in Claude Code (2.1.275 or later):

```
/plugin install sys-host --marketplace mikeoc61/sys_skill
```

See the repository [README](https://github.com/mikeoc61/sys_skill#readme) for
setup, examples and audit settings. License: MIT (see `LICENSE`).
