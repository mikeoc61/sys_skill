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
