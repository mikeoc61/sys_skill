#!/usr/bin/env python3
"""Print a JSON snapshot of stable host facts for an agent's first turn.

Extracted from sys_agent.py (v1.32.0), the "Host fact-gathering" section,
unchanged apart from this header, main() and one comment example. Stdlib only; read-only probes.
Usage: host_facts.py [--verbose]
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
import datetime
from typing import Any

def _safe_read(path: str, limit: int = 2048) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit).strip()
    except OSError:
        return ""


def _which_many(cmds: list[str]) -> list[str]:
    return [c for c in cmds if shutil.which(c)]


def _probe(argv: list[str], timeout: float = 5) -> str | None:
    """stdout of a read-only fact probe, or None when the tool is not on PATH,
    fails to spawn, times out, or exits non-zero — every fact probe treats
    those alike and falls back or omits the fact. stdin is detached so a probe
    can never read the user's terminal; undecodable bytes are replaced rather
    than raising, as in _safe_read. Callers that read the exit status itself
    as the answer (VM detection, sudo) run subprocess directly."""
    if not shutil.which(argv[0]):
        return None
    try:
        res = subprocess.run(argv, stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, errors="replace",
                             timeout=timeout, check=False)
    except (subprocess.SubprocessError, OSError):
        return None
    return res.stdout if res.returncode == 0 else None


# Check both sysstat directories for binary saDD or saYYYYMMDD files.
# The sarDD files are text reports.
_SAR_DATA_DIRS = ("/var/log/sysstat", "/var/log/sa")
_SAR_DATA_FILE = re.compile(r"^sa(\d{2}|\d{8})$")


def _gather_sar_history() -> dict[str, Any]:
    """Whether `sar` is installed AND has collected history. Installing the
    package puts `sar` on PATH but, on Debian/Pi OS, collection stays off
    until ENABLED="true" in /etc/default/sysstat; a bare `which` therefore
    cannot tell a usable `sar -u` from "Cannot open /var/log/sysstat/saDD".
    Empty when sar is absent (available_tools already says so); otherwise
    `daily_files` of 0 means installed but never collected. Stat-only, no
    subprocess; the data itself is live and left to commands."""
    if not shutil.which("sar"):
        return {}
    for d in _SAR_DATA_DIRS:
        try:
            n = sum(1 for f in os.listdir(d) if _SAR_DATA_FILE.match(f))
        except OSError:
            continue
        return {"data_dir": d, "daily_files": n}
    return {"daily_files": 0}


# Memory-policy sources (module constants so tests can point them at fixtures).
_CGROUP_ROOT = "/sys/fs/cgroup"
_PROC_CGROUPS = "/proc/cgroups"
_PSI_MEMORY = "/proc/pressure/memory"
_SWAPPINESS = "/proc/sys/vm/swappiness"
_PROC_SWAPS = "/proc/swaps"
_ZSWAP_ENABLED = "/sys/module/zswap/parameters/enabled"


def _cgroup_memory_v1_enabled() -> bool:
    """`enabled` column of the memory row in /proc/cgroups. v1/hybrid only:
    on v2 the file is not authoritative (6.12 Pi kernels omit the memory row
    entirely when CONFIG_MEMCG_V1 is off, though v2 memcg is live)."""
    for line in _safe_read(_PROC_CGROUPS, limit=4096).splitlines():
        f = line.split()
        if len(f) >= 4 and f[0] == "memory":
            return f[3] == "1"
    return False


def _gather_memory_policy_linux() -> dict[str, Any]:
    """Effective kernel memory policy — what the kernel resolved, not what
    config requests. Config and effect diverge in practice: Raspberry Pi
    firmware prepends `cgroup_disable=memory`, leaving systemd MemoryHigh=/
    MemoryMax= inert while `systemctl show` still prints them; and on Debian
    /etc/sysctl.conf (linked as 99-sysctl.conf) loads after most
    /etc/sysctl.d files and silently overrides them. Raw /proc/cmdline is
    deliberately not read: it holds both requests (a Pi can carry
    cgroup_disable= AND cgroup_enable=) plus root=PARTUUID identifiers.

      cgroup         v2 | hybrid | v1
      cgroup_memory  memory controller active (v2: root cgroup.controllers)
      psi            /proc/pressure/memory readable (Pi kernels need psi=1)
      swappiness     live vm.swappiness
      swap_kinds     sorted kinds from /proc/swaps: file | partition | zram
      zswap          compressed swap cache on; absent when not built

    Keys attached only when resolved. Pressure averages, memory.events
    counters, and swap used are live and stay commands."""
    mp: dict[str, Any] = {}
    root = _CGROUP_ROOT
    if os.path.exists(os.path.join(root, "cgroup.controllers")):
        mp["cgroup"] = "v2"
        mp["cgroup_memory"] = "memory" in _safe_read(
            os.path.join(root, "cgroup.controllers")).split()
    elif os.path.exists(os.path.join(root, "unified", "cgroup.controllers")):
        mp["cgroup"] = "hybrid"
        mp["cgroup_memory"] = _cgroup_memory_v1_enabled()
    elif os.path.isdir(root) and _safe_read(_PROC_CGROUPS, limit=64):
        mp["cgroup"] = "v1"
        mp["cgroup_memory"] = _cgroup_memory_v1_enabled()
    # With PSI disabled, _safe_read() returns an empty string.
    mp["psi"] = _safe_read(_PSI_MEMORY, limit=256).startswith("some")
    sw = _safe_read(_SWAPPINESS, limit=16)
    if sw.isdigit():
        mp["swappiness"] = int(sw)
    kinds: set[str] = set()
    for line in _safe_read(_PROC_SWAPS, limit=4096).splitlines()[1:]:
        f = line.split()
        if len(f) >= 2:
            # zram registers as type "partition"; the device name tells.
            kinds.add("zram" if f[0].startswith("/dev/zram") else f[1])
    if kinds:
        mp["swap_kinds"] = sorted(kinds)
    zs = _safe_read(_ZSWAP_ENABLED, limit=8)
    if zs in ("Y", "N"):
        mp["zswap"] = zs == "Y"
    return mp


# Hide virtual devices and filesystems from the disk inventory.
# Keep the device prefixes in sync with disk_smart.NO_SMART_PREFIXES.
_DISK_SKIP_DEV_PREFIXES = ("loop", "ram", "zram", "dm-", "sr", "fd")
_DISK_SKIP_FSTYPES = {
    "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2",
    "pstore", "bpf", "tracefs", "debugfs", "configfs", "fusectl",
    "securityfs", "mqueue", "hugetlbfs", "autofs", "rpc_pipefs",
    "binfmt_misc", "nsfs", "overlay", "squashfs", "ramfs",
}
# Hide snap, container, and temporary system mounts from the inventory.
_DISK_SKIP_MOUNT_PREFIXES = (
    "/snap/", "/var/lib/docker/", "/var/lib/containers/",
    "/run/", "/sys/", "/proc/", "/dev/",
)

# Hide Time Machine snapshot mounts under /Volumes/.timemachine. They repeat
# the backup disk's totals and can crowd out other volumes. Keep the backup
# volumes themselves in the list.
_DISK_SKIP_FSTYPES_DARWIN = {"devfs", "autofs", "lifs", "nullfs"}
_DISK_SKIP_MOUNT_PREFIXES_DARWIN = (
    "/System/Volumes/VM",
    "/System/Volumes/Preboot",
    "/System/Volumes/Update",
    "/System/Volumes/xarts",
    "/System/Volumes/iSCPreboot",
    "/System/Volumes/Hardware",
    "/System/Volumes/Recovery",
    "/private/var/vm",
    "/Volumes/.timemachine",
)


# Map the USB enclosure's vendor:product ID to the smartctl -d option it
# needs. The system provides the ID, but the option depends on the bridge
# chip. Keep this in sync with disk_smart.py's KNOWN_BRIDGE_HINTS.
_USB_BRIDGE_SMART_HINTS = {
    "04e8:4001": "sntasmedia",   # Samsung Portable SSD T7 (NVMe / ASMedia)
    "174c:55aa": "sntasmedia",   # ASMedia ASM1153/1351 generic
    "174c:1153": "sntasmedia",
    "152d:0578": "sntjmicron",   # JMicron JMS578 and kin
    "152d:0583": "sntjmicron",
    "152d:9561": "sntjmicron",
}


def _usb_bridge_ids(basename: str) -> tuple[str, str] | None:
    """Resolve a USB block device's bridge (vendor_id, product_id) as 4-hex
    lowercase strings, or None when the device is not USB-attached or the IDs
    can't be read. Prefers `udevadm` (authoritative; it walks the USB device
    tree); falls back to ascending sysfs for idVendor/idProduct. Unprivileged,
    Linux-only. Returns None for non-USB transports so callers can attach the
    `usb_ids` key only when it actually means a USB bridge."""
    out = _probe(["udevadm", "info", "--query=property", "-n", f"/dev/{basename}"])
    if out is not None:
        props: dict[str, str] = {}
        for line in out.splitlines():
            k, _, v = line.partition("=")
            if v:
                props[k] = v
        if props.get("ID_BUS") == "usb":
            vid = props.get("ID_VENDOR_ID")
            pid = props.get("ID_MODEL_ID")
            if vid and pid:
                return vid.strip().lower(), pid.strip().lower()
        return None                     # resolved, and it is not USB
    # If udevadm is unavailable, look for idVendor and idProduct in sysfs
    # by walking up from the block device.
    try:
        path = os.path.realpath(f"/sys/block/{basename}/device")
    except OSError:
        return None
    for _ in range(8):
        vid = _safe_read(os.path.join(path, "idVendor"), limit=16)
        pid = _safe_read(os.path.join(path, "idProduct"), limit=16)
        if vid and pid:
            return vid.strip().lower(), pid.strip().lower()
        parent = os.path.dirname(path)
        if parent == path or not parent.startswith("/sys"):
            break
        path = parent
    return None


def _augment_usb_smart_hints(devices: dict[str, dict[str, Any]]) -> None:
    """For USB-attached disks, attach `usb_ids` (the bridge vendor:product) and,
    when the bridge is recognized, `smartctl_device_type` (the `-d` token that
    reaches SMART through it). Mutates each device dict in place; no-op for
    non-USB transports and off Linux. Probes only devices whose transport is
    `usb` or unknown (the sysfs-fallback case), so native SATA/NVMe disks cost
    nothing extra."""
    if platform.system() != "Linux":
        return
    for name, d in devices.items():
        if d.get("transport") not in ("usb", None):
            continue
        ids = _usb_bridge_ids(name)
        if not ids:
            continue
        vid, pid = ids
        d["usb_ids"] = {"vendor": vid, "product": pid}
        hint = _USB_BRIDGE_SMART_HINTS.get(f"{vid}:{pid}")
        if hint:
            d["smartctl_device_type"] = hint


def _basename_to_disk(name: str) -> str:
    """Map a partition name back to its parent disk basename.
    sda1 -> sda; nvme0n1p3 -> nvme0n1; mmcblk0p2 -> mmcblk0."""
    if name.startswith(("nvme", "mmcblk")):
        idx = name.find("p")
        return name[:idx] if idx > 0 and name[idx + 1:].isdigit() else name
    return name.rstrip("0123456789") or name


def _read_block_devices() -> dict[str, dict[str, Any]]:
    """Return {basename: {model, size_bytes, rotational, bus, transport}} for
    physical block devices. Uses lsblk when present, /sys fallback otherwise.
    Unprivileged."""
    devices: dict[str, dict[str, Any]] = {}
    out = _probe(["lsblk", "-J", "-b", "-d", "-o",
                  "NAME,TYPE,SIZE,ROTA,TRAN,MODEL,VENDOR"])
    if out is not None:
        try:
            for d in json.loads(out).get("blockdevices", []):
                if d.get("type") != "disk":
                    continue
                name = d["name"]
                if name.startswith(_DISK_SKIP_DEV_PREFIXES):
                    continue
                devices[name] = {
                    "model": (d.get("model") or "").strip() or None,
                    "vendor": (d.get("vendor") or "").strip() or None,
                    "size_bytes": int(d["size"]) if d.get("size") else None,
                    "rotational": bool(int(d["rota"])) if d.get("rota") is not None else None,
                    "transport": d.get("tran") or None,
                }
        except ValueError:              # JSONDecodeError is a ValueError
            pass
    if devices:
        _augment_usb_smart_hints(devices)
        return devices
    # /sys fallback (no lsblk, or it errored)
    try:
        for entry in os.listdir("/sys/block"):
            if entry.startswith(_DISK_SKIP_DEV_PREFIXES):
                continue
            base = f"/sys/block/{entry}"
            size_sectors = _safe_read(f"{base}/size", limit=64)
            rota = _safe_read(f"{base}/queue/rotational", limit=4)
            model = _safe_read(f"{base}/device/model", limit=128)
            devices[entry] = {
                "model": model or None,
                "vendor": None,
                "size_bytes": int(size_sectors) * 512 if size_sectors.isdigit() else None,
                "rotational": rota == "1" if rota in ("0", "1") else None,
                "transport": None,
            }
    except OSError:
        pass
    _augment_usb_smart_hints(devices)
    return devices


def _read_mounts() -> list[tuple[str, str, str, list[str]]]:
    """Parse /proc/mounts -> [(source, mount_point, fstype, options)].
    Filters pseudo-fs, snap loops, and other agent-noise mounts."""
    out: list[tuple[str, str, str, list[str]]] = []
    raw = _safe_read("/proc/mounts", limit=65536)
    if not raw:
        return out
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        src, mnt, fstype, opts = parts[0], parts[1], parts[2], parts[3]
        if fstype in _DISK_SKIP_FSTYPES:
            continue
        if mnt.startswith(_DISK_SKIP_MOUNT_PREFIXES):
            continue
        # Octal-escape decode (\040 = space, \011 = tab) per fstab convention.
        for esc, ch in (("\\040", " "), ("\\011", "\t"), ("\\134", "\\")):
            mnt = mnt.replace(esc, ch)
            src = src.replace(esc, ch)
        out.append((src, mnt, fstype, opts.split(",")))
    return out


def _interesting_mount_opts(opts: list[str]) -> list[str]:
    """Keep only mount options the LLM would actually use."""
    keep = {"ro", "rw", "noatime", "relatime", "discard", "nodiratime",
            "sync", "async", "nodev", "nosuid", "noexec", "ssd", "compress"}
    return [o for o in opts if o in keep or o.startswith("compress=")]


def _gather_disk_facts_darwin() -> dict[str, Any]:
    """macOS host facts via `df -P -k`. Mount + fstype + usage only; no
    device sub-record (would require diskutil per-device parsing for marginal
    additional value). Same outer shape as the Linux path so the agent's
    consumer code does not branch."""
    out: dict[str, Any] = {"mounts": [], "unmounted_devices": []}
    # Use fixed columns and 1 KiB blocks. Filter in Python because macOS
    # and Linux use different df options for filesystem type.
    df_out = _probe(["df", "-P", "-k"])
    if df_out is None:
        return out

    # Read the filesystem type from mount, e.g. "/dev/disk3s1s1 on / (apfs, ...)".
    fstype_by_mount: dict[str, str] = {}
    for line in (_probe(["mount"]) or "").splitlines():
        m = re.match(r"^(\S+) on (.+?) \(([^,)]+)", line)
        if m:
            fstype_by_mount[m.group(2)] = m.group(3).strip()

    lines = df_out.splitlines()
    if not lines:
        return out
    for line in lines[1:]:
        parts = line.split(None, 5)
        if len(parts) < 6:
            continue
        source, blocks_s, used_s, avail_s, _pct_s, mnt = parts
        try:
            blocks = int(blocks_s)
            used_k = int(used_s)
            avail_k = int(avail_s)
        except ValueError:
            continue

        fstype = fstype_by_mount.get(mnt, "")
        if fstype in _DISK_SKIP_FSTYPES_DARWIN:
            continue
        if mnt.startswith(_DISK_SKIP_MOUNT_PREFIXES_DARWIN):
            continue
        # Hide /dev even if mount could not identify its filesystem type.
        if source == "devfs" or mnt == "/dev":
            continue

        total = blocks * 1024
        used = used_k * 1024
        free = avail_k * 1024
        pct = round(100.0 * used / total, 1) if total else None
        out["mounts"].append({
            "mount": mnt,
            "source": source,
            "fstype": fstype or None,
            "options": [],
            "total_gb": round(total / (1024 ** 3), 2),
            "free_gb": round(free / (1024 ** 3), 2),
            "used_gb": round(used / (1024 ** 3), 2),
            "percent_used": pct,
        })
    return out


def _device_subrecord(basename: str, d: dict[str, Any]) -> dict[str, Any]:
    """Shape a physical-device dict into the agent-facing sub-record. Single
    source of truth shared by the mounted and unmounted paths, so the two
    cannot drift. Attaches `usb_ids` and `smartctl_device_type` only when the
    USB-bridge probe resolved them (see _augment_usb_smart_hints)."""
    rec: dict[str, Any] = {
        "name": f"/dev/{basename}",
        "model": d.get("model"),
        "transport": d.get("transport"),
        "rotational": d.get("rotational"),
        "size_gb": round(d["size_bytes"] / (1024 ** 3), 2)
                    if d.get("size_bytes") else None,
    }
    if d.get("usb_ids"):
        rec["usb_ids"] = d["usb_ids"]
    if d.get("smartctl_device_type"):
        rec["smartctl_device_type"] = d["smartctl_device_type"]
    return rec


def _gather_disk_facts(verbose: bool = False) -> dict[str, Any]:
    """Mount-first disk topology for the agent's host facts.

    Linux: full picture - inventory + sizes + usage + fstype + rotational
        + bus, plus optional 1s IO sample in verbose tier.
    macOS: mount + fstype + usage only (no device sub-record, no IO sample).
    Other platforms: empty stub; caller drops the key.

    Outer shape is identical across platforms so consumer code never branches.
    """
    out: dict[str, Any] = {"mounts": [], "unmounted_devices": []}
    system = platform.system()

    if system == "Darwin":
        return _gather_disk_facts_darwin()

    if system != "Linux":
        return out

    devices = _read_block_devices()
    mounts = _read_mounts()

    # Map each mount to its underlying physical disk basename, where derivable.
    mounted_disks: set[str] = set()
    for src, mnt, fstype, opts in mounts:
        dev_base: str | None = None
        if src.startswith("/dev/"):
            name = src[len("/dev/"):]
            dev_base = _basename_to_disk(name)
            if dev_base in devices:
                mounted_disks.add(dev_base)

        try:
            st = os.statvfs(mnt)
            total = st.f_blocks * st.f_frsize
            free = st.f_bavail * st.f_frsize
            used = total - (st.f_bfree * st.f_frsize)
            pct = round(100.0 * used / total, 1) if total else None
        except OSError:
            total = free = used = pct = None

        entry: dict[str, Any] = {
            "mount": mnt,
            "source": src,
            "fstype": fstype,
            "options": _interesting_mount_opts(opts),
            "total_gb": round(total / (1024 ** 3), 2) if total else None,
            "free_gb": round(free / (1024 ** 3), 2) if free else None,
            "used_gb": round(used / (1024 ** 3), 2) if used else None,
            "percent_used": pct,
        }
        if dev_base and dev_base in devices:
            entry["device"] = _device_subrecord(dev_base, devices[dev_base])
        out["mounts"].append(entry)

    for name, d in devices.items():
        if name in mounted_disks:
            continue
        out["unmounted_devices"].append(_device_subrecord(name, d))

    if verbose:
        out["io_sample"] = _sample_disk_io(devices.keys())

    return out


def _read_diskstats() -> dict[str, tuple[int, int]]:
    """Parse /proc/diskstats -> {basename: (sectors_read, sectors_written)}.
    Sector size is 512 bytes per the kernel ABI, independent of physical
    block size."""
    snap: dict[str, tuple[int, int]] = {}
    raw = _safe_read("/proc/diskstats", limit=65536)
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 14:
            continue
        # fields: major minor name reads_completed reads_merged sectors_read
        # ms_reading writes_completed writes_merged sectors_written ...
        name = parts[2]
        if name.startswith(_DISK_SKIP_DEV_PREFIXES):
            continue
        try:
            snap[name] = (int(parts[5]), int(parts[9]))
        except ValueError:
            continue
    return snap


def _sample_disk_io(device_names) -> dict[str, dict[str, float]]:
    """1-second delta sample of /proc/diskstats. MB/s read/write per disk.
    Returns only entries for devices in `device_names` (the physical disks)."""
    wanted = set(device_names)
    first = _read_diskstats()
    time.sleep(1.0)
    second = _read_diskstats()
    result: dict[str, dict[str, float]] = {}
    for name in wanted:
        if name not in first or name not in second:
            continue
        sr1, sw1 = first[name]
        sr2, sw2 = second[name]
        # 512-byte sectors -> MB/s over 1s
        result[name] = {
            "read_mb_s": round((sr2 - sr1) * 512 / (1024 ** 2), 3),
            "write_mb_s": round((sw2 - sw1) * 512 / (1024 ** 2), 3),
        }
    return result


# -----------------------------------------------------------------------------
# Hardware identity (static platform facts)
# -----------------------------------------------------------------------------
# Gather static hardware facts at startup so the model knows which metrics
# it can ask for, such as battery status on a laptop or IPMI on a server.
# These checks need no elevated permissions.

# Map SMBIOS enclosure codes to broad hardware types such as laptop or server.
# The codes come from SMBIOS System Enclosure (type 3).
_DMI_CHASSIS_CLASS: dict[int, str] = {
    3: "desktop", 4: "desktop", 5: "desktop", 6: "desktop", 7: "desktop",
    13: "desktop", 24: "desktop", 34: "desktop", 35: "desktop",
    8: "laptop", 9: "laptop", 10: "laptop", 11: "laptop", 14: "laptop",
    30: "laptop", 31: "laptop", 32: "laptop",
    17: "server", 23: "server", 25: "server", 28: "server", 29: "server",
}

# Ignore common placeholder values in hardware identity fields.
_DMI_JUNK_VALUES = frozenset((
    "to be filled by o.e.m.", "system product name", "system manufacturer",
    "system version", "default string", "none", "unknown", "not specified",
    "not applicable", "oem",
))

# Check these product names for a VM when systemd-detect-virt is unavailable.
_DMI_VM_NEEDLES = (
    "kvm", "qemu", "vmware", "virtualbox", "virtual machine", "hvm domu",
    "xen", "amazon ec2", "parallels", "bochs",
)

# Use DMI vendor and product names to identify the cloud provider.
# Query the metadata service on demand for details such as region or instance ID.
_DMI_CLOUD_NEEDLES = (
    ("amazon ec2", "aws"),
    ("google compute engine", "gcp"),
    ("oraclecloud", "oci"),
    ("digitalocean", "digitalocean"),
)
# Azure and local Hyper-V share a vendor name. Identify Azure by its chassis tag.
_DMI_AZURE_ASSET_TAG = "7783-7084-3265-9085-8269-3286-77"


def _dmi_read(field: str) -> str:
    """Read a /sys/class/dmi/id field, filtering vendor placeholder junk.
    Returns '' when absent, unreadable, or junk. Unprivileged fields only
    (sys_vendor/product_name/chassis_type are world-readable; the root-only
    serial/UUID fields are never touched)."""
    val = _safe_read(f"/sys/class/dmi/id/{field}", limit=256).strip()
    return "" if val.lower() in _DMI_JUNK_VALUES else val


def _container_detected() -> bool:
    """Best-effort container detection. /.dockerenv is the cheap positive;
    the /proc/1/cgroup grep covers containerd/k8s/lxc but is known to
    false-negative on pure cgroup-v2 hosts — acceptable for a prior."""
    if os.path.exists("/.dockerenv"):
        return True
    cgroup = _safe_read("/proc/1/cgroup", limit=4096).lower()
    return any(n in cgroup for n in ("docker", "containerd", "kubepods", "lxc"))


def _vm_detected_linux(dmi_text: str) -> bool:
    """VM detection: systemd-detect-virt --vm when present (authoritative;
    exit 0 means a VM was detected), else DMI needles against the combined
    vendor+product text — QEMU puts "QEMU" in sys_vendor, VMware in
    product_name, so neither field alone covers both."""
    if shutil.which("systemd-detect-virt"):
        try:
            res = subprocess.run(
                ["systemd-detect-virt", "--vm"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            return res.returncode == 0
        except (subprocess.SubprocessError, OSError):
            pass
    t = dmi_text.lower()
    return any(n in t for n in _DMI_VM_NEEDLES)


def _cloud_provider_linux(dmi_text: str) -> str:
    """Cloud platform from DMI, or '' if not a recognized cloud.

    A classification (aws|gcp|azure|oci|digitalocean), not identity: it reveals
    the platform, never the instance. Sources are world-readable DMI fields VM
    detection also reads. Vendor/product needles are checked first (catches
    Nitro EC2, where sys_vendor is "Amazon EC2", plus GCP/OCI/DigitalOcean).
    Two fallbacks follow for hosts those needles miss:
      - Xen-generation EC2 (t2/m4/...) reports sys_vendor "Xen" /
        product_name "HVM domU" — no "amazon" in either — but stamps the BIOS
        (bios_version e.g. "4.11.amazon", bios_vendor occasionally "Amazon").
      - Azure sets the generic "Microsoft Corporation" vendor (shared with
        on-prem Hyper-V), disambiguated by its fixed chassis_asset_tag.
    Both fallback fields are world-readable and non-identifying. No IMDS call —
    instance metadata (region, instance-id, IAM role) stays a live, on-demand
    query, never a startup prior. /sys/hypervisor/uuid would also identify
    Xen-EC2 but is a UUID-class file, so it is deliberately not read."""
    t = dmi_text.lower()
    for needle, label in _DMI_CLOUD_NEEDLES:
        if needle in t:
            return label
    bios = f"{_dmi_read('bios_vendor')} {_dmi_read('bios_version')}".lower()
    if "amazon" in bios:
        return "aws"
    if _dmi_read("chassis_asset_tag").startswith(_DMI_AZURE_ASSET_TAG):
        return "azure"
    return ""


def _memory_gb_linux() -> float | None:
    """Total RAM from /proc/meminfo MemTotal, in GB (1 decimal)."""
    for line in _safe_read("/proc/meminfo", limit=4096).splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return round(int(parts[1]) * 1024 / (1024 ** 3), 1)
    return None


def _swap_gb_linux() -> float | None:
    """Configured swap from /proc/meminfo SwapTotal, GB (1 decimal). None when
    the field is absent; 0.0 is preserved (swap configured off) because it is a
    meaningful signal — on a low-RAM host, no swap means memory pressure ends in
    OOM-kills rather than swapping."""
    for line in _safe_read("/proc/meminfo", limit=4096).splitlines():
        if line.startswith("SwapTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return round(int(parts[1]) * 1024 / (1024 ** 3), 1)
    return None


def _sysctl_value(name: str) -> str:
    """`sysctl -n <name>` (macOS path); '' on any failure."""
    return (_probe(["sysctl", "-n", name]) or "").strip()


def _mac_has_battery() -> bool:
    """Laptop detection on macOS: an internal battery in `pmset -g batt`.
    Model identifiers stopped encoding the form factor on Apple Silicon
    ('Mac15,6' is an M3 MacBook Pro, 'Mac14,12' is a Mac Studio), so battery
    presence is the robust laptop signal, not the model-string prefix."""
    return "InternalBattery" in (_probe(["pmset", "-g", "batt"]) or "")


def _hwmon_sensors_linux() -> list[str]:
    """Names of /sys/class/hwmon devices (e.g. cpu_thermal, rpi_volt, nvme).
    Derived from sysfs, not curated — tells the model which sensor channels
    exist on this host without maintaining a map. Default-tier: a handful of
    short strings, and the strongest "this telemetry exists" signal — the
    channel names sit in context even if prompt guidance changes."""
    names: list[str] = []
    try:
        entries = sorted(os.listdir("/sys/class/hwmon"))
    except OSError:
        return names
    for e in entries:
        name = _safe_read(f"/sys/class/hwmon/{e}/name", limit=64)
        if name:
            names.append(name)
    return names


def _gather_hardware_facts() -> dict[str, Any]:
    """Static hardware identity: vendor, model, platform_class, memory_gb,
    swap_gb, and cloud (plus cpu_model on macOS, where the model identifier
    alone is opaque). `cloud` is the DMI-derived platform label
    (aws|gcp|azure|oci|...) when the host is a recognized cloud instance,
    absent otherwise.

    Fields are attached only when resolved, so key-presence is meaningful.
    `platform_class` is one of container|vm|sbc|laptop|desktop|server,
    resolved in that precedence order (a Pi inside Docker is a container
    first). Sources by platform:

      Linux SBC   /proc/device-tree/model  (authoritative on Pi/BeagleBone)
      Linux x86   /sys/class/dmi/id/{sys_vendor,product_name,chassis_type}
      macOS       sysctl hw.model / machdep.cpu.brand_string / hw.memsize,
                  pmset -g batt for the laptop/desktop split

    NOTE: the Darwin path is fixture-reasoned, not yet Mac-verified (same
    status the runtime snapshot shipped with). Validate with:
        sysctl -n hw.model machdep.cpu.brand_string hw.memsize
        pmset -g batt
    """
    hw: dict[str, Any] = {}
    system = platform.system()
    if system == "Linux":
        # Device-tree model is NUL-terminated in sysfs; strip it.
        dt_model = _safe_read(
            "/proc/device-tree/model", limit=256).rstrip("\x00").strip()
        dmi_vendor = _dmi_read("sys_vendor")
        dmi_product = _dmi_read("product_name")
        if dt_model:
            hw["model"] = dt_model
        elif dmi_product:
            hw["model"] = dmi_product
        if dmi_vendor:
            hw["vendor"] = dmi_vendor
        mem = _memory_gb_linux()
        if mem:
            hw["memory_gb"] = mem
        swap = _swap_gb_linux()
        if swap is not None:
            hw["swap_gb"] = swap
        cloud = _cloud_provider_linux(f"{dmi_vendor} {dmi_product}")
        if cloud:
            hw["cloud"] = cloud
        if _container_detected():
            hw["platform_class"] = "container"
        elif _vm_detected_linux(f"{dmi_vendor} {dmi_product}"):
            hw["platform_class"] = "vm"
        elif dt_model:
            hw["platform_class"] = "sbc"
        else:
            chassis = _safe_read("/sys/class/dmi/id/chassis_type", limit=8)
            cls = (_DMI_CHASSIS_CLASS.get(int(chassis))
                   if chassis.isdigit() else None)
            if cls:
                hw["platform_class"] = cls
    elif system == "Darwin":
        model = _sysctl_value("hw.model")
        if model:
            hw["vendor"] = "Apple"
            hw["model"] = model
            hw["platform_class"] = ("laptop" if _mac_has_battery()
                                    else "desktop")
        cpu = _sysctl_value("machdep.cpu.brand_string")
        if cpu:
            hw["cpu_model"] = cpu
        memsize = _sysctl_value("hw.memsize")
        if memsize.isdigit():
            hw["memory_gb"] = round(int(memsize) / (1024 ** 3), 1)
    return hw


# -----------------------------------------------------------------------------
# Runtime snapshot (running services + top processes by memory)
# -----------------------------------------------------------------------------
# Give the model real service and process names at startup. These are
# point-in-time facts. Use /facts refresh to gather them again.

# Cap the service list so it cannot crowd out the rest of the model's prompt.
RUNTIME_MAX_SERVICES = 80
# Top-N processes by aggregate resident memory. Override with SYS_TOP_PROCESSES.
RUNTIME_TOP_PROCESSES = 10                     # override: SYS_TOP_PROCESSES
# Hide Apple system jobs and open GUI apps from the macOS service list.
# GUI apps can still appear in the list of processes using the most memory.
_DARWIN_SERVICE_SKIP_PREFIXES = ("com.apple.", "application.")


def _top_processes_by_rss_linux(limit: int) -> list[dict[str, Any]]:
    """Top processes by aggregate RSS, read straight from /proc.

    Deliberately avoids `ps`: /proc is the one interface that behaves the same
    across distros, init systems, and userlands (procps vs busybox `ps` differ
    on `-o` format support), which matters for a multi-distro tool.

    Privacy: only basename(argv[0]) is kept; the rest of the command line —
    which can carry tokens/passwords in argv — is discarded before anything is
    recorded, so it never reaches the remote API. Processes sharing a name
    (worker pools) are aggregated into one entry with summed RSS and an
    instance count, which is the right signal for "what is using memory".
    """
    try:
        page = os.sysconf("SC_PAGE_SIZE")
    except (ValueError, OSError, AttributeError):
        page = 4096
    agg: dict[str, list[int]] = {}      # name -> [summed_rss_bytes, instances]
    try:
        pids = [e for e in os.listdir("/proc") if e.isdigit()]
    except OSError:
        return []
    for pid in pids:
        # statm fields: size resident shared text lib data dt (in pages).
        statm = _safe_read(f"/proc/{pid}/statm", limit=128)
        if not statm:
            continue
        try:
            resident_pages = int(statm.split()[1])
        except (IndexError, ValueError):
            continue
        if resident_pages == 0:
            continue                    # kernel threads, fully-swapped, etc.
        # Read raw bytes to split arguments on NUL. Kernel threads have no cmdline.
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                raw = f.read(4096)
        except OSError:
            continue                    # process vanished mid-scan
        if not raw:
            continue                    # kernel thread (no userspace argv)
        argv0 = raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
        name = os.path.basename(argv0) or argv0
        if not name:
            continue
        slot = agg.setdefault(name, [0, 0])
        slot[0] += resident_pages * page
        slot[1] += 1
    ranked = sorted(agg.items(), key=lambda kv: kv[1][0], reverse=True)[:limit]
    out: list[dict[str, Any]] = []
    for name, (rss_bytes, instances) in ranked:
        entry: dict[str, Any] = {
            "name": name,
            "rss_mb": round(rss_bytes / (1024 ** 2), 1),
        }
        if instances > 1:
            entry["count"] = instances
        out.append(entry)
    return out


def _systemd_services(state: str, limit: int, user: bool = False) -> list[str]:
    """systemd service units in `state` ("running" | "failed") via
    `systemctl list-units`, when present. Script-stable flags only, matching
    the guidance the prompt gives the model.

    `user=False` queries the system manager; `user=True` queries the per-user
    manager (`systemctl --user`), which is where services a user runs for
    themselves live — e.g. a `bitcoind.service` started with `systemctl
    --user`, invisible to the system-scope list. The user query needs a
    reachable user D-Bus session (present when sys_agent runs in the invoking
    user's login session; absent under sudo, cron, or a user without linger).

    Failed units are queried at SYSTEM scope only: high-signal for turn-one
    triage (a unit named here is a failure the model would otherwise spend a
    discovery pass finding), while user-scope failures are rarer and carry the
    same bus caveat, so they are left to an explicit `systemctl --user
    --failed` when a user unit is in question.

    Returns [] on non-systemd hosts (OpenRC, runit, sysvinit, ...): enumerating
    every init system is out of scope, and on those hosts `top_processes` still
    carries the naming signal through the process basename. Also [] when the
    relevant bus is unreachable (container, no user bus), since list-units
    exits non-zero there — and, for failed units, on a healthy host.
    """
    argv = ["systemctl", *(["--user"] if user else []), "list-units",
            "--type=service", f"--state={state}",
            "--no-legend", "--plain", "--no-pager"]
    units: list[str] = []
    for line in (_probe(argv) or "").splitlines():
        parts = line.split()
        # --plain --no-legend => "UNIT LOAD ACTIVE SUB DESCRIPTION"; take UNIT.
        if parts and parts[0].endswith(".service"):
            units.append(parts[0])
            if len(units) >= limit:
                break
    return units


def _top_processes_by_rss_darwin(limit: int) -> list[dict[str, Any]]:
    """Top processes by aggregate RSS on macOS, via BSD `ps`.

    macOS has no /proc, so this uses `ps -axo rss=,comm=`. `comm` is the full
    executable PATH with no arguments (unlike `command`/`args`), which buys two
    things: argv — and any secrets in it — never leaves the host, and macOS app
    paths containing spaces survive, since basename() handles
    `/Applications/Some App.app/Contents/MacOS/Some App` correctly whereas
    whitespace-splitting `command` would not. `rss` is reported in 1024-byte
    units. Same aggregation as Linux: programs sharing a name are summed with an
    instance count.

    NOTE: depends on macOS `ps -o comm=` emitting the full executable path
    rather than the truncated accounting name (`ucomm`, MAXCOMLEN=16). If a
    given macOS build truncates here, long names would clip the same way the
    Linux /proc/comm cap does — validate on the Mac (see module header).
    """
    out = _probe(["ps", "-axo", "rss=,comm="])
    if out is None:
        return []
    agg: dict[str, list[int]] = {}      # name -> [summed_rss_kb, instances]
    for line in out.splitlines():
        # Split once to preserve spaces in application paths.
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        rss_s, comm = parts
        try:
            rss_kb = int(rss_s)
        except ValueError:
            continue                    # header/garbage line
        name = os.path.basename(comm.strip()) or comm.strip()
        if not name:
            continue
        slot = agg.setdefault(name, [0, 0])
        slot[0] += rss_kb
        slot[1] += 1
    ranked = sorted(agg.items(), key=lambda kv: kv[1][0], reverse=True)[:limit]
    out: list[dict[str, Any]] = []
    for name, (rss_kb, instances) in ranked:
        entry: dict[str, Any] = {"name": name, "rss_mb": round(rss_kb / 1024, 1)}
        if instances > 1:
            entry["count"] = instances
        out.append(entry)
    return out


def _running_services_darwin(limit: int) -> list[str]:
    """Running launchd jobs on macOS via `launchctl list` — the analog to the
    Linux systemd-unit list.

    Filtered to currently-running jobs (numeric PID column) with Apple-owned
    labels removed (`_DARWIN_SERVICE_SKIP_PREFIXES`). Scope is the invoking
    user's launchd domain (unprivileged), mirroring the Linux probe running as
    the invoking user. Label only — no paths or args. Note the naming-disambig
    payoff is softer than the systemd case: launchd labels are reverse-DNS
    (`homebrew.mxcl.postgresql`) and rarely diverge from what you'd guess the
    way `openclaw` -> `openclaw-gateway.service` did.
    """
    out = _probe(["launchctl", "list"])
    if out is None:
        return []
    labels: list[str] = []
    # Output is TAB-separated: "PID\tStatus\tLabel", with a header row.
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            parts = line.split()
        if len(parts) < 3:
            continue
        pid, label = parts[0], parts[-1]
        if not pid.isdigit():
            continue                    # not currently running ("-")
        if label.startswith(_DARWIN_SERVICE_SKIP_PREFIXES):
            continue                    # Apple system noise
        labels.append(label)
        if len(labels) >= limit:
            break
    return labels


def _gather_runtime_facts_darwin() -> dict[str, Any]:
    """macOS runtime snapshot: launchd jobs + top processes by RSS, mirroring
    the Linux probe's shape and aggregation.

    NOT YET behaviorally verified on macOS from the Linux dev environment — the
    parsers are fixture-tested, but two facts only the Mac can confirm: that
    `ps -axo rss=,comm=` prints the full exec path (not the truncated `ucomm`),
    and the exact `launchctl list` column format. Validate before trusting:
        ps -axo rss=,comm= | sort -rn | head
        launchctl list | head
    """
    return {
        "running_services": _running_services_darwin(RUNTIME_MAX_SERVICES),
        "top_processes": _top_processes_by_rss_darwin(RUNTIME_TOP_PROCESSES),
    }


def _gather_runtime_facts() -> dict[str, Any]:
    """Startup runtime snapshot: {'running_services': [...], 'top_processes':
    [...]}. Linux implemented; macOS stubbed; other platforms empty. Outer
    shape is stable so `gather_host_facts` attaches only the non-empty keys."""
    system = platform.system()
    if system == "Linux":
        return {
            "running_services": _systemd_services("running", RUNTIME_MAX_SERVICES),
            "running_services_user": _systemd_services(
                "running", RUNTIME_MAX_SERVICES, user=True),
            "failed_services": _systemd_services("failed", RUNTIME_MAX_SERVICES),
            "top_processes": _top_processes_by_rss_linux(RUNTIME_TOP_PROCESSES),
        }
    if system == "Darwin":
        return _gather_runtime_facts_darwin()
    return {}


def _boot_epoch() -> float | None:
    """Epoch seconds of last boot, or None. Linux: now - /proc/uptime[0].
    macOS: the 'sec' field of `sysctl -n kern.boottime`. Unprivileged on both."""
    system = platform.system()
    if system == "Linux":
        data = _safe_read("/proc/uptime", limit=64).split()
        if data:
            try:
                return time.time() - float(data[0])
            except ValueError:
                return None
        return None
    if system == "Darwin":
        m = re.search(r"sec\s*=\s*(\d+)", _sysctl_value("kern.boottime"))
        if m:
            return float(m.group(1))
    return None


def _gather_network_interfaces() -> dict[str, str]:
    """Stable interface inventory: name -> kind (wifi|ethernet|thunderbolt|
    bridge|bluetooth|other). Names and roles are stable per host; IPs, MACs,
    SSIDs, and link state are deliberately excluded (volatile and/or
    identifying) — live network state is a command away. Linux keeps only
    device-backed interfaces (a `device` entry under /sys/class/net/<if>),
    which naturally drops lo/veth/docker/bridge noise; wireless is detected
    by the `wireless` subdir. Darwin parses `networksetup
    -listallhardwareports` (stock, unprivileged) and classifies from the
    Hardware Port label — "Thunderbolt Ethernet" is a NIC, so the ethernet
    test precedes the thunderbolt test. Returns {} on any failure."""
    system = platform.system()
    out: dict[str, str] = {}
    if system == "Linux":
        base = "/sys/class/net"
        try:
            names = sorted(os.listdir(base))
        except OSError:
            return {}
        for name in names:
            path = os.path.join(base, name)
            if not os.path.exists(os.path.join(path, "device")):
                continue
            wireless = os.path.isdir(os.path.join(path, "wireless"))
            out[name] = "wifi" if wireless else "ethernet"
        return out
    if system == "Darwin":
        ports = _probe(["networksetup", "-listallhardwareports"])
        if ports is None:
            return {}
        port = ""
        for line in ports.splitlines():
            if line.startswith("Hardware Port:"):
                port = line.partition(":")[2].strip()
            elif line.startswith("Device:") and port:
                dev = line.partition(":")[2].strip()
                label = port.lower()
                if "wi-fi" in label or "airport" in label:
                    kind = "wifi"
                elif "bluetooth" in label:
                    kind = "bluetooth"
                elif "bridge" in label:
                    kind = "bridge"
                elif "ethernet" in label:
                    kind = "ethernet"
                elif "thunderbolt" in label:
                    kind = "thunderbolt"
                else:
                    kind = "other"
                if dev:
                    out[dev] = kind
                port = ""
        return out
    return {}


def _gather_time_facts() -> dict[str, Any]:
    """Stable temporal orientation: timezone + last-boot time + uptime_hours.
    Unprivileged and cross-platform (boot time from /proc/uptime on Linux,
    kern.boottime on macOS). Keys attached only when resolved. Lets the model
    interpret log timestamps and gauge reboot recency on turn one without a
    probe; current wall-clock is still a live `date`/`uptime` away."""
    out: dict[str, Any] = {}
    now = time.localtime()
    tzname = now.tm_zone or (
        time.tzname[1] if now.tm_isdst > 0 else time.tzname[0])
    off = now.tm_gmtoff
    if tzname:
        if off is not None:
            sign = "+" if off >= 0 else "-"
            hh, mm = divmod(abs(off) // 60, 60)
            out["timezone"] = f"{tzname} (UTC{sign}{hh:02d}:{mm:02d})"
        else:
            out["timezone"] = tzname
    boot = _boot_epoch()
    if boot is not None:
        out["boot_time"] = datetime.datetime.fromtimestamp(
            boot).isoformat(timespec="seconds")
        out["uptime_hours"] = round((time.time() - boot) / 3600, 1)
    return out


# Check whether approved commands can use sudo. They run in a new session
# without a terminal, so sudo cannot prompt or use the user's cached password.
# The probe runs under the same conditions (new session, no stdin), which also
# catches a sudoers requiretty. Only running "sudo -n true" answers reliably:
# "sudo -n -v" fails on a passwordless host, and "sudo -n -l true" succeeds
# where a password is required. The probe can write to the system auth log.
# "password_required" also covers users with no sudo access.
SUDO_PROBE_TIMEOUT = 3.0


def _sudo_mode() -> str | None:
    """How sudo behaves for an approved command, or None when the probe was
    inconclusive (timeout, spawn error) so nothing is asserted either way."""
    if os.geteuid() == 0:
        return "running_as_root"
    if not shutil.which("sudo"):
        return "not_installed"
    try:
        proc = subprocess.run(
            ["sudo", "-n", "true"], stdin=subprocess.DEVNULL,
            capture_output=True, timeout=SUDO_PROBE_TIMEOUT,
            start_new_session=True,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return "passwordless" if proc.returncode == 0 else "password_required"


def gather_host_facts() -> dict[str, Any]:
    uname = platform.uname()
    facts: dict[str, Any] = {
        "system": uname.system,
        "release": uname.release,
        "machine": uname.machine,
        "node": uname.node,
        "python": platform.python_version(),
        "shell": os.environ.get("SHELL", "unknown"),
        "user": os.environ.get("USER") or os.environ.get("USERNAME") or "unknown",
        "cwd": os.getcwd(),
        "home": os.path.expanduser("~"),
        "lang": os.environ.get("LANG", ""),
        "term": os.environ.get("TERM", ""),
    }
    if uname.system == "Linux":
        kv: dict[str, str] = {}
        for line in _safe_read("/etc/os-release").splitlines():
            if "=" in line:
                k, _, v = line.partition("=")
                kv[k.strip()] = v.strip().strip('"')
        facts["distro_id"] = kv.get("ID", "")
        facts["distro_pretty"] = kv.get("PRETTY_NAME", "")
        facts["distro_version_id"] = kv.get("VERSION_ID", "")
    if uname.system == "Darwin":
        facts["mac_version"] = platform.mac_ver()[0]
    candidates = [
        # package managers
        "apt", "apt-get", "dnf", "yum", "pacman", "zypper", "brew", "pkg",
        # init / services
        "systemctl", "service", "launchctl", "rc-service",
        # network
        "ip", "ifconfig", "ss", "netstat", "iptables", "nft", "nmcli", "dig", "host",
        # editors
        "vim", "nvim", "nano", "emacs",
        # core utilities
        "curl", "wget", "git", "jq", "rsync", "tmux", "screen", "tree",
        # containers / VMs
        "docker", "podman", "kubectl",
        # cloud / infra automation
        "aws", "gcloud", "az", "terraform", "ansible",
        # remote access / crypto
        "ssh", "scp", "openssl",
        # python ecosystem
        "python3", "pip", "pip3", "uv", "poetry", "pipx",
        # disk / filesystem inspection
        "lsblk", "findmnt", "df", "du", "blkid", "smartctl",
        # performance history (sysstat package)
        "sar", "sadf", "iostat", "mpstat",
        # hardware / power / sensor telemetry
        "vcgencmd", "sensors", "upower", "dmidecode", "ipmitool",
    ]
    facts["available_tools"] = _which_many(candidates)

    facts["hostname"] = socket.gethostname()
    facts["package_managers"] = _which_many([
        "apt", "apt-get", "dnf", "yum", "pacman", "zypper", "brew", "apk", "pkg"
    ])
    facts["init_tools"] = _which_many(["systemctl", "service", "launchctl", "rc-service"])
    facts["container_tools"] = _which_many(["docker", "podman", "kubectl"])
    facts["virtual_env"] = os.environ.get("VIRTUAL_ENV", "")

    # Omit sudo status if the probe could not complete.
    sudo = _sudo_mode()
    if sudo:
        facts["sudo"] = sudo

    # Include interface names and types. Leave addresses and link status out.
    interfaces = _gather_network_interfaces()
    if interfaces:
        facts["network_interfaces"] = interfaces

    # Timezone and boot details help the model interpret logs on its first turn.
    facts.update(_gather_time_facts())

    hardware = _gather_hardware_facts()
    if hardware:
        facts["hardware"] = hardware

    # Read sensor names from Linux hwmon, such as cpu_thermal or pwmfan.
    if platform.system() == "Linux":
        hwmon = _hwmon_sensors_linux()
        if hwmon:
            facts["hwmon_sensors"] = hwmon
        memory_policy = _gather_memory_policy_linux()
        if memory_policy:
            facts["memory_policy"] = memory_policy

    sar = _gather_sar_history()
    if sar:
        facts["sar_history"] = sar

    try:
        usage = shutil.disk_usage(os.getcwd())
        facts["cwd_disk"] = {
            "total_gb": round(usage.total / (1024 ** 3), 2),
            "free_gb": round(usage.free / (1024 ** 3), 2),
        }
    except OSError:
        pass

    disk = _gather_disk_facts(verbose=False)
    if disk["mounts"] or disk["unmounted_devices"]:
        facts["disks"] = disk

    # Include only the service and process lists we could fill.
    runtime = _gather_runtime_facts()
    if runtime.get("running_services"):
        facts["running_services"] = runtime["running_services"]
    if runtime.get("running_services_user"):
        facts["running_services_user"] = runtime["running_services_user"]
    if runtime.get("failed_services"):
        facts["failed_services"] = runtime["failed_services"]
    if runtime.get("top_processes"):
        facts["top_processes"] = runtime["top_processes"]

    return facts


def gather_verbose_host_facts() -> dict[str, Any]:
    facts = gather_host_facts()
    facts["cpu_count"] = os.cpu_count()
    facts["path"] = os.environ.get("PATH", "")

    facts["container_detected"] = _container_detected()

    network_tools = _which_many(["ip", "ifconfig", "netstat", "route"])
    facts["network_tools"] = network_tools

    # Sample disk I/O for one second when Linux disk facts are available.
    if "disks" in facts and platform.system() == "Linux":
        sample = _gather_disk_facts(verbose=True).get("io_sample")
        if sample:
            facts["disks"]["io_sample"] = sample

    return facts


# -----------------------------------------------------------------------------
# Tool schema (shared core, provider-specific wrappers)
# -----------------------------------------------------------------------------


def main(argv: list[str]) -> int:
    global RUNTIME_TOP_PROCESSES
    try:
        RUNTIME_TOP_PROCESSES = max(1, int(os.environ.get(
            "SYS_TOP_PROCESSES", RUNTIME_TOP_PROCESSES)))
    except ValueError:
        pass
    verbose = "--verbose" in argv
    facts = gather_verbose_host_facts() if verbose else gather_host_facts()
    json.dump(facts, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
