# Host notes

Field-tested notes from sys_agent, keyed to the facts `host_facts.py` emits.

## Services and logs (systemd)

- `running_services` are SYSTEM units: `systemctl status <unit>`, logs via
  `journalctl -u <unit>`. `running_services_user` are per-user units:
  `systemctl --user status <unit>`, `journalctl --user -u <unit>`. User
  units take no sudo; sudo queries the wrong manager and fails.
- On a systemd host, `journalctl` is the log source for a service. Prefer
  `journalctl -u <unit> -n 100 --no-pager`, narrowed with `--since`,
  `-p err` or `-b`, over searching `/var/log`.
- If a named service is in neither list, check `systemctl status <unit>`
  then `systemctl --user status <unit>` before assuming a log path.
  `running_services_user` is empty when the user D-Bus session was
  unreachable at collection time (sudo, cron, no linger).
- `failed_services` are system units failed at collection time. Confirm
  with `systemctl status` and the journal before acting; the unit may have
  restarted since. An empty list is not proof of health: user-scope
  failures are not collected (`systemctl --user --failed`).

## Time

`timezone`, `boot_time`, `uptime_hours` let you interpret log timestamps
and reboot recency. Use `date` / `uptime` for live values.

## Memory

- `hardware.swap_gb: 0` means no swap: on a low-RAM host, memory pressure
  ends in OOM kills rather than swapping.
- `memory_policy` (Linux) is effective kernel state, not configuration.
  - `cgroup_memory: false`: the memory controller is off, so systemd
    `MemoryHigh=`/`MemoryMax=` and container limits are NOT enforced even
    though `systemctl show` prints them. Raspberry Pi firmware passes
    `cgroup_disable=memory`; re-enabling needs `cgroup_enable=memory` in
    `/boot/firmware/cmdline.txt` and a reboot (a change: only on request).
  - When it is true, inspect a capped unit with
    `systemctl [--user] show -p MemoryCurrent,MemoryHigh,MemoryMax <unit>`
    and `/sys/fs/cgroup$(systemctl [--user] show -p ControlGroup --value <unit>)/memory.events`
    (`high` = reclaim throttling, `max`/`oom_kill` = hard-limit hits).
  - `psi: true`: `/proc/pressure/memory` (and a cgroup's
    `memory.pressure`) is the first measure of pressure: stall time, which
    free memory does not show. `psi: false`: do not propose those files.
  - `swappiness` is the live value and beats any file in `/etc/sysctl.d`
    (on Debian `/etc/sysctl.conf` loads as `99-sysctl.conf`). `swap_kinds`
    and `zswap` say what backs swap.

### Memory on macOS

None of the Linux notes above apply (no cgroups, PSI or swappiness). The
measures, one command each:

- `sysctl kern.memorystatus_vm_pressure_level` is the headline: the
  kernel's pressure level (1 normal, 2 warn, 4 critical). Check it on
  every memory question.
- `memory_pressure -Q` prints "System-wide memory free percentage". It
  can read a healthy 45% while the level is warn, so never call pressure
  normal from the percentage alone.
- `vm_stat`: read the page size from its header (16 KiB on Apple silicon,
  4 KiB on Intel). "Pages free" near zero is normal (file cache fills
  RAM), so do not flag it. "Pages occupied by compressor" is the RAM the
  compressor uses; "Pages stored in compressor" is the data it holds.
  Their ratio is the compression ratio, and a large compressor (a third
  of RAM or more) means the machine is short of memory even when the
  pressure level is normal.
- `sysctl vm.swapusage`: macOS adds swap files under `/private/var/vm` as
  needed, so `total` grows and is not a cap.
- `Swapins`, `Swapouts`, `Compressions` and `Pageouts` in `vm_stat` count
  since boot. Judge them by the change between two samples a minute or
  more apart, not by size: high swap with a flat `Swapouts` is leftover
  from earlier pressure, not current pressure.
- Per-process memory: `ps` RSS leaves out compressed and swapped pages, so
  it undercounts idle apps. `top -l 1 -o mem -n 15 -stats pid,command,mem`
  sorts by memory footprint, which includes them; use it first. It also
  surfaces system processes that `ps` hides: `loginwindow`,
  `WindowServer` and `authd` can grow to gigabytes over a long uptime.
  Its header line `PhysMem: ... (N wired, N compressor)` and the
  swapins/swapouts totals give a one-command summary. Sum helper processes by
  name (Chrome and Electron renderers, `Code Helper`) to get per-app
  totals. `com.apple.WebKit.WebContent` serves Safari and every app that
  embeds WebKit, so do not attribute it to Safari without checking.
- macOS has no swap-off or OOM-killer tuning to suggest. Relief is
  quitting apps or closing tabs, and a restart clears swap built up over
  a long uptime (a change: only on request).

### Performance on macOS ("my Mac is slow")

Measure before suggesting anything, in this order, and name the
bottleneck you found before any remedy:

1. Memory: the measures above (pressure level first).
2. CPU: `top -l 2 -o cpu -n 10 -stats pid,command,cpu` and read the
   second sample only (the first sample's %CPU is meaningless). Usual
   suspects: `mds`/`mds_stores`/`mdworker` (Spotlight), `backupd` (Time
   Machine), `bird`/`cloudd` (iCloud), `photoanalysisd`, `WindowServer`
   (high with many displays or windows), browser helpers. `kernel_task`
   high often means thermal management holding the CPU back, not real
   kernel work.
3. Thermal: `pmset -g therm` ("No thermal warning level has been
   recorded" is fine); `pmset -g thermlog` follows changes.
   `powermetrics` needs sudo.
4. Disk space: `df -h /System/Volumes/Data` (on Apple silicon `df /`
   shows the sealed system volume, which always looks nearly empty).
   Under roughly 10% free, swap and updates suffer. Find the biggest
   folders with `du -sh ~/Library/Caches/* ~/Library/Application\ Support/* 2>/dev/null | sort -h | tail`.
5. Background work: `tmutil status` (`Running = 1` is a backup in
   progress), `mdutil -s /` (indexing state), `launchctl list` for
   agents. A busy Spotlight or backup is usually temporary: say so and
   recheck later instead of acting.

Remedies, each tied to a measured symptom and each a change (only on
request):

- Spotlight stuck at high CPU for hours: `sudo mdutil -E /` rebuilds the
  index (sudo needs a password: give the user the command). Rebuilding
  makes things slower for a while before they get better.
- Names resolving wrong or slowly after a network or VPN change:
  `sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder` (the
  user runs it). Not a speed fix for anything else.
- Low disk space: report the largest folders and let the user choose
  what to remove. Do not delete files in `~/Library/Caches` or elsewhere
  yourself: apps rebuild those caches, some hold offline data, and it
  frees space without making anything faster.
- System processes grown over a long uptime (`WindowServer`,
  `loginwindow`, kernel wired memory): a restart is the honest fix.
- A runaway app or agent: name it and its owner; quitting it or removing
  a launch agent is the user's choice.

Do not suggest these folk remedies: `sudo purge` (it drops a file cache
that was already reclaimable, so the system reads it all back), "RAM
cleaner" apps, routine cache deletion, `periodic daily weekly monthly`
(the system already runs it), or repairing disk permissions (gone since
OS X 10.11).

## Cloud VMs

`hardware.cloud` (aws, gcp, azure, oci) is classified from DMI. Storage is
network-attached (a full root disk is a provider volume resize, not local
`parted`), and provider firewalls (security groups, NACLs) sit on top of
host `iptables`/`ufw`, so the real answer may be at the provider. Instance
metadata is not collected; query it only when needed:

- AWS IMDSv2: `PUT /latest/api/token` on 169.254.169.254 with
  `X-aws-ec2-metadata-token-ttl-seconds`, then send the token in
  `X-aws-ec2-metadata-token`.
- GCP: `metadata.google.internal` with header `Metadata-Flavor: Google`.

## Disks and SMART

- A device whose `transport` is `usb` sits behind a USB bridge, which
  hides whether the drive is SATA or NVMe, so bare `smartctl -a /dev/sdX`
  often fails. Use `smartctl -d <smartctl_device_type> -a /dev/sdX` when
  the record has that field. With only `usb_ids` (unknown bridge), try
  `-d sat`, then `-d sntasmedia`, `-d sntjmicron`. smartctl usually needs
  root.
- NVMe health: the primary signals are overall health, Critical Warning,
  Available Spare vs threshold, Percentage Used, and Media/Data Integrity
  Errors. Unsafe Shutdowns, Warning/Critical temperature time and Error
  Log Entries are lifetime totals: judge them by rate of change across
  checks, not absolute size. Behind a USB bridge the unsafe-shutdown count
  climbs under normal use (many bridges never forward the shutdown
  notification). Flag a counter only when it is rising or a threshold is
  breached.
- `sar_history` present means sysstat has recorded history; use
  `sar`/`sadf` for past load before guessing.

## Raspberry Pi

When `hardware.model` says Raspberry Pi and `vcgencmd` is available:
`vcgencmd get_throttled` decodes undervoltage and throttling; on a Pi 5
`vcgencmd pmic_read_adc` reads per-rail PMIC current and voltage, a real
power-draw measurement. Measure rather than infer.

## Networking

- `network_interfaces` maps interface name to kind (wifi, ethernet, ...).
  Addresses, MACs and link state are not collected; read them live
  (`ip addr`, `ifconfig <if>`).
- macOS redacts Wi-Fi identifiers (SSID, BSSID) for CLI tools without a
  location entitlement: `system_profiler`, `wdutil info` and
  `ipconfig getsummary <if>` all print `<redacted>`, and no tool escapes
  it. If the task needs to know which network, say so and ask the user.
  Otherwise `ipconfig getsummary <if>` is the one-shot L3 diagnostic
  (addresses, router, DHCP lease, DNS, link, Wi-Fi security mode), better
  than chaining `route`/`netstat`/`ifconfig`.
