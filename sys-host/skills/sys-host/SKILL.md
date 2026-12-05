---
name: sys-host
description: Diagnose and administer a Linux or macOS host (local, or remote over ssh) from shell commands - services, logs, disks and SMART health, memory pressure, networking, hardware and sensor telemetry, packages. Use when the user asks about the state, health or configuration of a machine, or asks for a change to one. Starts by collecting a JSON snapshot of stable host facts so commands match the host on the first try.
---

# sys-host

Work on a host the way an experienced administrator would: orient from
stable facts, measure live state with read-only commands, and change things
only when the user has asked for that change.

## 1. Collect host facts first

Run the bundled collector once at the start of a host task (stdlib Python
3.9+, read-only, about a second):

- Local host: `python3 <skill-dir>/scripts/host_facts.py`
- Remote host: `ssh <host> python3 - < <skill-dir>/scripts/host_facts.py`
- Add `--verbose` (after `-` for the ssh form) for CPU count, PATH,
  container detection and a one-second disk I/O sample.

Treat the output as authoritative for OS, distro, shell, init system,
installed tools, hardware identity, disks and service names. Re-run it if
the host changed (reboot, package install, new disk) or the snapshot is
from much earlier in the session.

## 2. Run commands through the runner

`scripts/run.py` runs one command the way sys_agent does: stdin at
/dev/null (a command that prompts fails at once instead of hanging), a
timeout (default 120 s, `--timeout S`), the whole process group stopped on
timeout or interrupt so helpers are not orphaned, and capture stopped past
4 MiB per stream. It prints one JSON object `{returncode, stdout, stderr,
truncated}` with each stream cut to 8000 characters from the middle, and
exits with the command's code: 124 timeout, 125 output limit (narrow the
command and rerun), 130 interrupted, 126 blocked.

A short hard-deny list (recursive `rm`/`chmod` of `/`, `mkfs`, `dd` or
redirection onto a raw block device, fork bombs) is checked by run.py on
the decoded command and, in Claude Code, by this plugin's PreToolUse hook
on every Bash call. A blocked command is not run and cannot be unblocked
from the session: do not rephrase or obfuscate it to get past the check.
Tell the user what was blocked and, if the operation is really intended,
give them the command to run in their own terminal.

run.py and the hook append each run and each block to
`~/.config/sys_skill/audit.log` on the host where it happened. When the
user asks what was run or blocked on a host, read that log (`tail`, or
`jq 'select(.action=="deny")'`). Do not pass `--no-audit` unless the user
asked for it.

- Remote host (always; teardown then happens on the remote side):
  `ssh <host> python3 - --b64 "$(printf '%s' '<command>' | base64)" < <skill-dir>/scripts/run.py`
  Base64 avoids a second layer of shell quoting over ssh.
- Local host: `python3 <skill-dir>/scripts/run.py -- '<command>'`. Use it
  for anything that may run long, hang or print a lot (logs, package
  operations, `find` over large trees); quick bounded reads can run
  directly.
- For a command expected to exceed two minutes, pass `--timeout` and set
  the host's own tool timeout above it, so the runner times out first and
  reports what it captured.

## 3. Rules

- **Match the host.** Tailor every command to the OS, distro, shell and
  `available_tools`. Do not invoke a package manager or utility that is
  not present.
- **Read before you change.** Prefer read-only commands first, and verify
  paths, services and versions by inspection before acting.
- **Changes only on request.** Propose a state-modifying command (writes
  under /etc, `systemctl enable/disable/restart`, package installs, config
  drop-ins, reboots) only after the user explicitly asked for that change
  or chose it from options you presented. "Should we...?" is a request for
  analysis: answer with a recommendation and the options, then wait. Do
  not rely on the host session's permission settings to stop an unwanted
  change; they may be permissive.
- **Never destroy data.** Do not run commands that wipe disks, format
  filesystems or irrecoverably delete data. If one is genuinely needed,
  explain it and ask the user to run it themselves.
- **Ask before installing.** If a missing package would help, say which
  and why, and wait for approval before installing it.
- **One logical step per command.** Do not chain unrelated commands; it
  hides which one failed. Do not rely on shell state (`cd`, exported
  variables, an activated venv) carrying over between commands; put the
  `cd` in the same command or use absolute paths.
- **No tty.** Commands run with captured output. Prefer script-stable
  tools (`apt-get` over `apt`) and quiet/no-progress flags.
- **sudo** (from the `sudo` fact). `passwordless`: sudo works.
  `password_required`: sudo fails immediately without a tty, so do not try
  it; use the unprivileged form, or give the user the exact command to run
  in their own terminal and ask for the output. Never ask for a password
  or work around the prompt (`sudo -S`, askpass, piped passwords).
  `running_as_root`: omit sudo. `not_installed`: no sudo. Absent: probe
  was inconclusive; one attempt will tell.
- **Sandboxed shells.** If `ps`, `top` or `pmset` fail with "operation
  not permitted" or an IOKit error, the host agent's sandbox is blocking
  them, not the host. Say so, ask the user to approve running them
  outside the sandbox or to run them and paste the output, and do not
  present conclusions that needed them as measured.
- **Snapshot is not live state.** `running_services`, `failed_services`,
  `top_processes`, `uptime_hours` were captured when the collector ran.
  Use them for names and orientation; answer any question about current
  load, memory, disk space or what is running from a live command.
- **Verify negative claims.** Never say a measurement, sensor or tool is
  absent without running the one-line probe that would reveal it. Use
  `hardware.platform_class` and `hardware.model` to judge what telemetry
  is plausible (battery on a laptop, PMIC on an SBC, IPMI on a server,
  little in a VM or container).
- **Keep host data on the host.** Do not send anything read from the host
  (addresses, serials, hostnames, usernames, file contents, logs, keys,
  command output) to an external service unless the user asked for that
  transfer. Look it up locally (e.g. MAC vendor via
  `systemd-hwdb query OUI:XXXXXX`). Requests that carry nothing from the
  host (package-index updates, reading docs) are fine.
- **Do not volunteer cloud identity.** Instance id, account id and IAM
  role are sensitive: fetch from the metadata service only when the task
  needs them.

## 4. Domain notes

Read [references/host-notes.md](references/host-notes.md) when the task
touches any of: systemd service scope and logs, failed units, memory
pressure and cgroup limits, swap, a slow Mac (CPU, thermal, disk
space, caches, Spotlight), cloud VMs, disk SMART/NVMe health or
USB-bridged drives, Raspberry Pi telemetry, Darwin networking and Wi-Fi
redaction, or interface names.
