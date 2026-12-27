"""Linux read-only system intelligence adapter using /proc, /sys, and safe optional utilities."""

from __future__ import annotations

import os
import platform
import shutil
import sys
import time
from pathlib import Path
from typing import Callable

from core.process_runner import ProcessTimeoutError, resolve_safe_executable, run_process
from system_intelligence.models import (
    BatteryMetrics,
    CPUMetrics,
    CapabilityStatus,
    GPUInfo,
    GPUMetrics,
    MemoryMetrics,
    NetworkInterface,
    NetworkMetrics,
    OSInfo,
    ProcessInfo,
    ProcessListMetrics,
    ServiceInfo,
    ServiceListMetrics,
    StorageMetrics,
    StoragePartition,
    TemperatureMetrics,
    TemperatureSensor,
    sanitize_os_text,
)


_PSEUDO_FS = frozenset({
    "proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "cgroup", "cgroup2",
    "debugfs", "tracefs", "securityfs", "pstore", "bpf", "mqueue", "hugetlbfs",
    "overlay", "squashfs", "nsfs", "fusectl", "autofs", "ramfs",
})

_PCI_VENDORS = {
    "0x10de": "NVIDIA",
    "0x1002": "AMD",
    "0x8086": "Intel",
}


def _parse_nvidia_smi_output(text: str) -> list[GPUInfo]:
    gpus: list[GPUInfo] = []
    for raw in text.splitlines():
        parts = [p.strip() for p in raw.split(",")]
        if len(parts) < 6:
            continue

        def _float_or_none(val: str) -> float | None:
            if not val or val.casefold() in {"n/a", "[n/a]", "[not supported]", "unknown"}:
                return None
            try:
                return float(val)
            except ValueError:
                return None

        def _mb_to_bytes(val: str) -> int | None:
            f = _float_or_none(val)
            return int(f * 1024 * 1024) if f is not None and f >= 0 else None

        fan_val = _float_or_none(parts[6]) if len(parts) >= 7 else None
        gpus.append(
            GPUInfo(
                vendor="NVIDIA",
                model=sanitize_os_text(parts[0], 120),
                utilization_percent=_float_or_none(parts[1]),
                dedicated_memory_total_bytes=_mb_to_bytes(parts[2]),
                dedicated_memory_used_bytes=_mb_to_bytes(parts[3]),
                temperature_celsius=_float_or_none(parts[4]),
                power_watts=_float_or_none(parts[5]),
                fan_speed_rpm=int(fan_val) if fan_val is not None and fan_val >= 0 else None,
                source="nvidia-smi",
            )
        )
    return gpus


class LinuxAdapter:
    """Reads Linux /proc and /sys interfaces without root; accepts custom roots for testing."""

    platform_name = "Linux"

    def __init__(
        self,
        *,
        proc_root: str | os.PathLike[str] = "/proc",
        sys_root: str | os.PathLike[str] = "/sys",
        which_fn: Callable[..., str | None] = shutil.which,
        runner_fn: Callable[..., object] = run_process,
        disk_usage_fn: Callable[[str], object] = shutil.disk_usage,
    ) -> None:
        self.proc_root = Path(proc_root)
        self.sys_root = Path(sys_root)
        self._which = which_fn
        self._run = runner_fn
        self._disk_usage = disk_usage_fn

    def _read_text(self, path: Path) -> str | None:
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except (OSError, PermissionError):
            return None

    def get_os_info(self) -> OSInfo:
        uptime: float | None = None
        raw_up = self._read_text(self.proc_root / "uptime")
        if raw_up:
            try:
                uptime = float(raw_up.split()[0])
            except (IndexError, ValueError):
                uptime = None
        return OSInfo(
            os_name="Linux",
            os_release=platform.release(),
            os_version=platform.version(),
            architecture=platform.architecture()[0],
            machine=platform.machine(),
            python_version=sys.version.split()[0],
            uptime_seconds=uptime,
            status=CapabilityStatus.SUPPORTED,
        )

    @staticmethod
    def _parse_proc_stat_line(line: str) -> tuple[int, int] | None:
        parts = line.split()
        if len(parts) < 5:
            return None
        try:
            vals = [int(v) for v in parts[1:]]
        except ValueError:
            return None
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        total = sum(vals)
        return total, idle

    def _read_cpu_times(self) -> tuple[tuple[int, int] | None, list[tuple[int, int]]]:
        raw = self._read_text(self.proc_root / "stat")
        if not raw:
            return None, []
        agg: tuple[int, int] | None = None
        cores: list[tuple[int, int]] = []
        for line in raw.splitlines():
            if line.startswith("cpu "):
                agg = self._parse_proc_stat_line(line)
            elif line.startswith("cpu") and line[3:4].isdigit():
                parsed = self._parse_proc_stat_line(line)
                if parsed:
                    cores.append(parsed)
        return agg, cores

    def get_cpu_metrics(self, *, sample_interval: float = 0.0) -> CPUMetrics:
        model: str | None = None
        logical = os.cpu_count()
        physical_ids: set[tuple[str, str]] = set()
        freq_mhz: float | None = None

        cpuinfo = self._read_text(self.proc_root / "cpuinfo")
        if cpuinfo:
            cur_phys = ""
            for line in cpuinfo.splitlines():
                if ":" not in line:
                    continue
                k, v = (p.strip() for p in line.split(":", 1))
                if k == "model name" and model is None:
                    model = sanitize_os_text(v, 160)
                elif k == "cpu MHz" and freq_mhz is None:
                    try:
                        freq_mhz = float(v)
                    except ValueError:
                        pass
                elif k == "physical id":
                    cur_phys = v
                elif k == "core id":
                    physical_ids.add((cur_phys, v))

        load1 = load5 = load15 = None
        loadavg = self._read_text(self.proc_root / "loadavg")
        if loadavg:
            parts = loadavg.split()
            if len(parts) >= 3:
                try:
                    load1, load5, load15 = float(parts[0]), float(parts[1]), float(parts[2])
                except ValueError:
                    pass

        util: float | None = None
        per_core: list[float] = []
        if sample_interval > 0:
            agg1, cores1 = self._read_cpu_times()
            if agg1 is not None:
                time.sleep(min(max(sample_interval, 0.05), 1.0))
                agg2, cores2 = self._read_cpu_times()
                if agg2 is not None and agg2[0] > agg1[0]:
                    dt = agg2[0] - agg1[0]
                    di = agg2[1] - agg1[1]
                    util = round(max(0.0, min(100.0, ((dt - di) / dt) * 100.0)), 2)
                for c1, c2 in zip(cores1, cores2):
                    if c2[0] > c1[0]:
                        dt = c2[0] - c1[0]
                        di = c2[1] - c1[1]
                        per_core.append(round(max(0.0, min(100.0, ((dt - di) / dt) * 100.0)), 2))

        cpu_temp = None
        temps = self.get_temperature_metrics()
        cpu_sensors = [s.temperature_celsius for s in temps.sensors if s.category == "cpu"]
        if cpu_sensors:
            cpu_temp = max(cpu_sensors)

        status = CapabilityStatus.SUPPORTED if (cpuinfo or loadavg or logical) else CapabilityStatus.UNAVAILABLE
        note = "" if util is not None else "Instantaneous snapshot; use monitoring interval for CPU utilization %."
        return CPUMetrics(
            model=model,
            logical_count=logical,
            physical_count=len(physical_ids) if physical_ids else None,
            utilization_percent=util,
            per_core_percent=tuple(per_core),
            frequency_mhz=freq_mhz,
            load_average_1m=load1,
            load_average_5m=load5,
            load_average_15m=load15,
            temperature_celsius=cpu_temp,
            source="/proc",
            status=status,
            note=note,
        )

    def get_memory_metrics(self) -> MemoryMetrics:
        raw = self._read_text(self.proc_root / "meminfo")
        if not raw:
            return MemoryMetrics(status=CapabilityStatus.UNAVAILABLE, note="/proc/meminfo is not readable.")
        kv: dict[str, int] = {}
        for line in raw.splitlines():
            if ":" not in line:
                continue
            key, rest = line.split(":", 1)
            toks = rest.strip().split()
            if not toks:
                continue
            try:
                kv[key.strip()] = int(toks[0]) * 1024
            except ValueError:
                continue
        total = kv.get("MemTotal")
        avail = kv.get("MemAvailable")
        if total is None or total <= 0:
            return MemoryMetrics(status=CapabilityStatus.UNAVAILABLE, note="MemTotal missing or invalid.")
        used = max(0, total - avail) if avail is not None else None
        util = round((used / total) * 100.0, 2) if used is not None else None
        swap_total = kv.get("SwapTotal")
        swap_free = kv.get("SwapFree")
        swap_used = max(0, swap_total - swap_free) if (swap_total is not None and swap_free is not None) else None
        swap_util = round((swap_used / swap_total) * 100.0, 2) if (swap_total and swap_total > 0 and swap_used is not None) else None
        return MemoryMetrics(
            total_bytes=total,
            available_bytes=avail,
            used_bytes=used,
            utilization_percent=util,
            swap_total_bytes=swap_total,
            swap_used_bytes=swap_used,
            swap_utilization_percent=swap_util,
            source="/proc/meminfo",
            status=CapabilityStatus.SUPPORTED,
        )

    def get_gpu_metrics(self) -> GPUMetrics:
        gpus: list[GPUInfo] = []
        nvsmi = resolve_safe_executable("nvidia-smi", which_fn=self._which)
        if nvsmi:
            try:
                res = self._run(
                    [
                        nvsmi,
                        "--query-gpu=name,utilization.gpu,memory.total,memory.used,temperature.gpu,power.draw,fan.speed",
                        "--format=csv,noheader,nounits",
                    ],
                    timeout=5.0,
                    capture_output=True,
                )
                if getattr(res, "returncode", 1) == 0:
                    gpus.extend(_parse_nvidia_smi_output(getattr(res, "stdout", "")))
            except (OSError, ProcessTimeoutError):
                pass

        if not gpus:
            drm = self.sys_root / "class" / "drm"
            if drm.is_dir():
                for card in sorted(drm.glob("card[0-9]*")):
                    dev = card / "device"
                    if not dev.is_dir():
                        continue
                    vendor_id = (self._read_text(dev / "vendor") or "").strip().casefold()
                    vendor = _PCI_VENDORS.get(vendor_id, vendor_id or "Unknown")
                    busy_raw = self._read_text(dev / "gpu_busy_percent")
                    busy = None
                    if busy_raw:
                        try:
                            val = float(busy_raw.strip())
                            busy = val if 0.0 <= val <= 100.0 else None
                        except ValueError:
                            busy = None
                    gpus.append(
                        GPUInfo(
                            vendor=vendor,
                            model=f"{vendor} DRM ({card.name})",
                            utilization_percent=busy,
                            source="sysfs/drm",
                        )
                    )
        if not gpus:
            return GPUMetrics(status=CapabilityStatus.UNAVAILABLE, note="No supported GPU interface (nvidia-smi or /sys/class/drm) detected.")
        return GPUMetrics(gpus=tuple(gpus), status=CapabilityStatus.SUPPORTED)

    def get_temperature_metrics(self) -> TemperatureMetrics:
        sensors: list[TemperatureSensor] = []
        thermal = self.sys_root / "class" / "thermal"
        if thermal.is_dir():
            for zone in sorted(thermal.glob("thermal_zone*")):
                raw_t = self._read_text(zone / "temp")
                if not raw_t:
                    continue
                try:
                    val = float(raw_t.strip())
                    celsius = val / 1000.0 if abs(val) > 200 else val
                except ValueError:
                    continue
                if not (-40.0 <= celsius <= 150.0):
                    continue
                label = sanitize_os_text(self._read_text(zone / "type") or zone.name, 80)
                low = label.casefold()
                cat = "cpu" if ("cpu" in low or "pkg" in low or "x86" in low) else ("gpu" if "gpu" in low else ("storage" if "nvme" in low or "ssd" in low else "other"))
                sensors.append(TemperatureSensor(name=label, temperature_celsius=round(celsius, 1), category=cat, source="sysfs/thermal"))

        hwmon = self.sys_root / "class" / "hwmon"
        if hwmon.is_dir():
            for chip in sorted(hwmon.glob("hwmon*")):
                chip_name = sanitize_os_text(self._read_text(chip / "name") or chip.name, 60)
                for temp_file in sorted(chip.glob("temp*_input")):
                    raw_t = self._read_text(temp_file)
                    if not raw_t:
                        continue
                    try:
                        val = float(raw_t.strip())
                        celsius = val / 1000.0 if abs(val) > 200 else val
                    except ValueError:
                        continue
                    if not (-40.0 <= celsius <= 150.0):
                        continue
                    idx = temp_file.name.split("_", 1)[0]
                    lbl = sanitize_os_text(self._read_text(chip / f"{idx}_label") or f"{chip_name}:{idx}", 80)
                    low = f"{chip_name} {lbl}".casefold()
                    cat = "cpu" if ("core" in low or "k10temp" in low or "cpu" in low) else ("gpu" if "gpu" in low or "amdgpu" in low else ("storage" if "nvme" in low else "other"))
                    sensors.append(TemperatureSensor(name=lbl, temperature_celsius=round(celsius, 1), category=cat, source="sysfs/hwmon"))

        if not sensors:
            return TemperatureMetrics(status=CapabilityStatus.UNAVAILABLE, note="No readable thermal sensors found under /sys/class.")
        return TemperatureMetrics(sensors=tuple(sensors), status=CapabilityStatus.SUPPORTED)

    def get_battery_metrics(self) -> BatteryMetrics:
        ps_root = self.sys_root / "class" / "power_supply"
        if not ps_root.is_dir():
            return BatteryMetrics(battery_present=False, charging_state="not_present", status=CapabilityStatus.UNSUPPORTED, note="No power_supply interface present.")
        ac_online: bool | None = None
        for entry in sorted(ps_root.iterdir()):
            t = (self._read_text(entry / "type") or "").strip().casefold()
            if t == "mains":
                online_raw = (self._read_text(entry / "online") or "").strip()
                if online_raw in {"0", "1"}:
                    ac_online = online_raw == "1"
        for entry in sorted(ps_root.iterdir()):
            t = (self._read_text(entry / "type") or "").strip().casefold()
            if t != "battery":
                continue
            cap_raw = self._read_text(entry / "capacity")
            pct = None
            if cap_raw:
                try:
                    val = float(cap_raw.strip())
                    pct = val if 0.0 <= val <= 100.0 else None
                except ValueError:
                    pct = None
            st_raw = (self._read_text(entry / "status") or "unknown").strip().casefold()
            full_now = self._read_text(entry / "energy_full") or self._read_text(entry / "charge_full")
            full_design = self._read_text(entry / "energy_full_design") or self._read_text(entry / "charge_full_design")
            health = None
            if full_now and full_design:
                try:
                    fn, fd = float(full_now.strip()), float(full_design.strip())
                    if fd > 0:
                        health = round(min(100.0, max(0.0, (fn / fd) * 100.0)), 1)
                except ValueError:
                    health = None
            return BatteryMetrics(
                battery_present=True,
                ac_connected=ac_online,
                percent=pct,
                charging_state=sanitize_os_text(st_raw, 40),
                health_percent=health,
                source=f"sysfs/power_supply/{entry.name}",
                status=CapabilityStatus.SUPPORTED,
            )
        return BatteryMetrics(
            battery_present=False,
            ac_connected=ac_online,
            charging_state="not_present",
            status=CapabilityStatus.UNSUPPORTED,
            note="No battery detected (desktop/AC-only system).",
        )

    def get_storage_metrics(self) -> StorageMetrics:
        mounts_raw = self._read_text(self.proc_root / "mounts")
        if not mounts_raw:
            return StorageMetrics(status=CapabilityStatus.UNAVAILABLE, note="/proc/mounts is not readable.")
        disk_stats: dict[str, tuple[int, int]] = {}
        raw_ds = self._read_text(self.proc_root / "diskstats")
        if raw_ds:
            for line in raw_ds.splitlines():
                parts = line.split()
                if len(parts) >= 10:
                    try:
                        dev_name = parts[2]
                        disk_stats[dev_name] = (int(parts[5]) * 512, int(parts[9]) * 512)
                    except ValueError:
                        continue

        partitions: list[StoragePartition] = []
        seen_mounts: set[str] = set()
        for line in mounts_raw.splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            dev, mnt, fstype = parts[0], parts[1], parts[2]
            if fstype in _PSEUDO_FS or mnt in seen_mounts:
                continue
            seen_mounts.add(mnt)
            try:
                usage = self._disk_usage(mnt)
                total = int(getattr(usage, "total", 0))
                used = int(getattr(usage, "used", 0))
                free = int(getattr(usage, "free", 0))
            except (OSError, PermissionError):
                continue
            if total <= 0:
                continue
            pct = round((used / total) * 100.0, 2)
            base_dev = Path(dev).name
            rb, wb = disk_stats.get(base_dev, (None, None))
            partitions.append(
                StoragePartition(
                    device=sanitize_os_text(dev, 80),
                    mount_point=sanitize_os_text(mnt, 120),
                    filesystem_type=sanitize_os_text(fstype, 32),
                    total_bytes=total,
                    used_bytes=used,
                    free_bytes=free,
                    utilization_percent=pct,
                    read_bytes=rb,
                    write_bytes=wb,
                )
            )
        if not partitions:
            return StorageMetrics(status=CapabilityStatus.UNAVAILABLE, note="No accessible physical storage partitions found.")
        return StorageMetrics(partitions=tuple(partitions), status=CapabilityStatus.SUPPORTED)

    def get_processes(self, *, limit: int = 50) -> ProcessListMetrics:
        if not self.proc_root.is_dir():
            return ProcessListMetrics(status=CapabilityStatus.UNAVAILABLE, note="/proc is unavailable.")
        procs: list[ProcessInfo] = []
        denied = 0
        for entry in self.proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            try:
                raw_status = (entry / "status").read_text(encoding="utf-8", errors="replace")
            except PermissionError:
                denied += 1
                continue
            except OSError:
                continue
            name = ""
            state = "unknown"
            ppid: int | None = None
            threads: int | None = None
            rss: int | None = None
            uid_label: str | None = None
            for line in raw_status.splitlines():
                if ":" not in line:
                    continue
                k, v = (p.strip() for p in line.split(":", 1))
                if k == "Name":
                    name = sanitize_os_text(v, 80)
                elif k == "State":
                    state = v.split()[0] if v else "unknown"
                elif k == "PPid":
                    try:
                        ppid = int(v)
                    except ValueError:
                        pass
                elif k == "Threads":
                    try:
                        threads = int(v)
                    except ValueError:
                        pass
                elif k == "VmRSS":
                    toks = v.split()
                    if toks:
                        try:
                            rss = int(toks[0]) * 1024
                        except ValueError:
                            pass
                elif k == "Uid":
                    toks = v.split()
                    if toks:
                        uid_label = f"uid:{toks[0]}"
            exe_path = None
            try:
                exe_path = sanitize_os_text(os.readlink(entry / "exe"), 160)
            except OSError:
                exe_path = None
            procs.append(
                ProcessInfo(
                    pid=pid,
                    name=name or f"pid-{pid}",
                    executable_path=exe_path,
                    memory_rss_bytes=rss,
                    user_label=uid_label,
                    thread_count=threads,
                    parent_pid=ppid,
                    status=state,
                )
            )
        procs.sort(key=lambda p: (-(p.memory_rss_bytes or 0), p.pid))
        return ProcessListMetrics(
            processes=tuple(procs[: max(1, min(limit, 200))]),
            total_count=len(procs),
            access_denied_count=denied,
            status=CapabilityStatus.SUPPORTED,
        )

    def get_services(self, *, limit: int = 50) -> ServiceListMetrics:
        systemctl = resolve_safe_executable("systemctl", which_fn=self._which)
        if not systemctl:
            return ServiceListMetrics(
                manager="none",
                status=CapabilityStatus.UNSUPPORTED,
                note="systemctl not found; systemd may not be present on this Linux system.",
            )
        try:
            res = self._run(
                [systemctl, "list-units", "--type=service", "--all", "--no-pager", "--no-legend"],
                timeout=8.0,
                capture_output=True,
            )
        except PermissionError:
            return ServiceListMetrics(manager="systemd", status=CapabilityStatus.PERMISSION_DENIED, note="Permission denied querying systemd.")
        except (OSError, ProcessTimeoutError):
            return ServiceListMetrics(manager="systemd", status=CapabilityStatus.ERROR, note="systemctl query failed or timed out.")
        if getattr(res, "returncode", 1) != 0:
            return ServiceListMetrics(manager="systemd", status=CapabilityStatus.UNAVAILABLE, note="systemd is not active or returned an error.")
        services: list[ServiceInfo] = []
        for raw in getattr(res, "stdout", "").splitlines():
            parts = raw.split(None, 4)
            if len(parts) < 4:
                continue
            unit, _load, active, _sub = parts[0], parts[1], parts[2], parts[3]
            desc = sanitize_os_text(parts[4], 120) if len(parts) >= 5 else None
            services.append(
                ServiceInfo(
                    name=sanitize_os_text(unit, 100),
                    display_name=sanitize_os_text(unit, 100),
                    state=sanitize_os_text(active, 32),
                    description=desc,
                )
            )
            if len(services) >= max(1, min(limit, 200)):
                break
        return ServiceListMetrics(services=tuple(services), manager="systemd", status=CapabilityStatus.SUPPORTED)

    def get_network_metrics(self) -> NetworkMetrics:
        raw_dev = self._read_text(self.proc_root / "net" / "dev")
        if not raw_dev:
            return NetworkMetrics(status=CapabilityStatus.UNAVAILABLE, note="/proc/net/dev is not readable.")
        interfaces: list[NetworkInterface] = []
        for line in raw_dev.splitlines()[2:]:
            if ":" not in line:
                continue
            name, stats_raw = line.split(":", 1)
            iface = name.strip()
            cols = stats_raw.split()
            if len(cols) < 12:
                continue
            try:
                rx_b, rx_p, rx_err, rx_drop = int(cols[0]), int(cols[1]), int(cols[2]), int(cols[3])
                tx_b, tx_p, tx_err, tx_drop = int(cols[8]), int(cols[9]), int(cols[10]), int(cols[11])
            except ValueError:
                continue
            net_dir = self.sys_root / "class" / "net" / iface
            oper = (self._read_text(net_dir / "operstate") or "").strip().casefold()
            is_up = (oper == "up") if oper else None
            mac = (self._read_text(net_dir / "address") or "").strip() or None
            interfaces.append(
                NetworkInterface(
                    name=sanitize_os_text(iface, 40),
                    is_up=is_up,
                    mac_address=mac,
                    bytes_received=rx_b,
                    bytes_sent=tx_b,
                    packets_received=rx_p,
                    packets_sent=tx_p,
                    errors_in=rx_err,
                    errors_out=tx_err,
                    drops_in=rx_drop,
                    drops_out=tx_drop,
                )
            )
        return NetworkMetrics(interfaces=tuple(interfaces), status=CapabilityStatus.SUPPORTED)
