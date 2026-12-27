"""Windows read-only system intelligence adapter using stdlib Win32 ctypes and optional utilities."""

from __future__ import annotations

import ctypes
import os
import platform
import shutil
import sys
import time
from ctypes import wintypes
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
from system_intelligence.platform_adapters.linux import _parse_nvidia_smi_output


def _filetime_to_int(ft: wintypes.FILETIME) -> int:
    return (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)


def _read_registry_cpu_info() -> tuple[str | None, float | None]:
    if os.name != "nt":
        return None, None
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
            model = None
            freq_mhz = None
            try:
                raw_name, _t = winreg.QueryValueEx(key, "ProcessorNameString")
                model = sanitize_os_text(str(raw_name), 160)
            except OSError:
                pass
            try:
                raw_mhz, _t = winreg.QueryValueEx(key, "~MHz")
                freq_mhz = float(raw_mhz)
            except (OSError, ValueError):
                pass
            return model, freq_mhz
    except OSError:
        return None, None


def _read_registry_gpus() -> list[GPUInfo]:
    if os.name != "nt":
        return []
    found: list[GPUInfo] = []
    try:
        import winreg

        base_path = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_path) as base_key:
            for idx in range(16):
                sub_name = f"{idx:04d}"
                try:
                    with winreg.OpenKey(base_key, sub_name) as sub_key:
                        desc, _t = winreg.QueryValueEx(sub_key, "DriverDesc")
                        model = sanitize_os_text(str(desc), 120)
                        if not model:
                            continue
                        low = model.casefold()
                        vendor = "NVIDIA" if "nvidia" in low else ("AMD" if ("amd" in low or "radeon" in low) else ("Intel" if "intel" in low else "Unknown"))
                        mem_bytes = None
                        try:
                            qw_mem, _t2 = winreg.QueryValueEx(sub_key, "HardwareInformation.qwMemorySize")
                            if isinstance(qw_mem, int) and qw_mem > 0:
                                mem_bytes = qw_mem
                        except OSError:
                            pass
                        found.append(
                            GPUInfo(
                                vendor=vendor,
                                model=model,
                                dedicated_memory_total_bytes=mem_bytes,
                                source="windows_registry",
                            )
                        )
                except OSError:
                    continue
    except OSError:
        return []
    return found


class WindowsAdapter:
    """Read-only Windows monitoring via Win32 ctypes APIs; requires no admin privileges for basic metrics."""

    platform_name = "Windows"

    def __init__(
        self,
        *,
        which_fn: Callable[..., str | None] = shutil.which,
        runner_fn: Callable[..., object] = run_process,
        disk_usage_fn: Callable[[str], object] = shutil.disk_usage,
    ) -> None:
        self._which = which_fn
        self._run = runner_fn
        self._disk_usage = disk_usage_fn

    def get_os_info(self) -> OSInfo:
        uptime_s: float | None = None
        if os.name == "nt":
            try:
                k32 = ctypes.windll.kernel32
                k32.GetTickCount64.restype = ctypes.c_uint64
                uptime_s = round(k32.GetTickCount64() / 1000.0, 2)
            except (AttributeError, OSError):
                uptime_s = None
        return OSInfo(
            os_name="Windows",
            os_release=platform.release(),
            os_version=platform.version(),
            architecture=platform.architecture()[0],
            machine=platform.machine(),
            python_version=sys.version.split()[0],
            uptime_seconds=uptime_s,
            status=CapabilityStatus.SUPPORTED if os.name == "nt" else CapabilityStatus.UNAVAILABLE,
        )

    def _get_system_times(self) -> tuple[int, int, int] | None:
        if os.name != "nt":
            return None
        try:
            idle = wintypes.FILETIME()
            kernel = wintypes.FILETIME()
            user = wintypes.FILETIME()
            ok = ctypes.windll.kernel32.GetSystemTimes(
                ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
            )
            if not ok:
                return None
            return _filetime_to_int(idle), _filetime_to_int(kernel), _filetime_to_int(user)
        except (AttributeError, OSError):
            return None

    def get_cpu_metrics(self, *, sample_interval: float = 0.0) -> CPUMetrics:
        if os.name != "nt":
            return CPUMetrics(status=CapabilityStatus.UNAVAILABLE, note="Not running on Windows.")
        model, freq_mhz = _read_registry_cpu_info()
        if not model:
            model = sanitize_os_text(platform.processor() or "Unknown CPU", 160)
        logical = os.cpu_count()
        util: float | None = None
        if sample_interval > 0:
            t1 = self._get_system_times()
            if t1 is not None:
                time.sleep(min(max(sample_interval, 0.05), 1.0))
                t2 = self._get_system_times()
                if t2 is not None:
                    d_idle = t2[0] - t1[0]
                    d_total = (t2[1] - t1[1]) + (t2[2] - t1[2])
                    if d_total > 0:
                        busy = max(0, d_total - d_idle)
                        util = round(max(0.0, min(100.0, (busy / d_total) * 100.0)), 2)
        note = "" if util is not None else "Use monitoring interval for CPU utilization %. Load average and CPU temperature are not exposed by standard Win32 APIs without extra drivers."
        return CPUMetrics(
            model=model,
            logical_count=logical,
            physical_count=None,
            utilization_percent=util,
            frequency_mhz=freq_mhz,
            source="win32/GetSystemTimes+winreg",
            status=CapabilityStatus.SUPPORTED,
            note=note,
        )

    def get_memory_metrics(self) -> MemoryMetrics:
        if os.name != "nt":
            return MemoryMetrics(status=CapabilityStatus.UNAVAILABLE, note="Not running on Windows.")

        class _MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", wintypes.DWORD),
                ("dwMemoryLoad", wintypes.DWORD),
                ("ullTotalPhys", ctypes.c_uint64),
                ("ullAvailPhys", ctypes.c_uint64),
                ("ullTotalPageFile", ctypes.c_uint64),
                ("ullAvailPageFile", ctypes.c_uint64),
                ("ullTotalVirtual", ctypes.c_uint64),
                ("ullAvailVirtual", ctypes.c_uint64),
                ("ullAvailExtendedVirtual", ctypes.c_uint64),
            ]

        try:
            mem = _MEMORYSTATUSEX()
            mem.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):
                return MemoryMetrics(status=CapabilityStatus.ERROR, note="GlobalMemoryStatusEx failed.")
        except (AttributeError, OSError):
            return MemoryMetrics(status=CapabilityStatus.UNAVAILABLE, note="GlobalMemoryStatusEx unavailable.")

        total = int(mem.ullTotalPhys)
        avail = int(mem.ullAvailPhys)
        used = max(0, total - avail)
        util = round((used / total) * 100.0, 2) if total > 0 else None
        # Page file total is commit limit minus physical RAM; only commit beyond RAM indicates paging pressure.
        pf_total = max(0, int(mem.ullTotalPageFile) - total)
        commit_used = max(0, int(mem.ullTotalPageFile) - int(mem.ullAvailPageFile))
        pf_used = min(pf_total, max(0, commit_used - used)) if pf_total > 0 else 0
        pf_util = round((pf_used / pf_total) * 100.0, 2) if pf_total > 0 else None
        pressure = "high" if (util or 0) >= 90 else ("moderate" if (util or 0) >= 75 else "normal")
        return MemoryMetrics(
            total_bytes=total,
            available_bytes=avail,
            used_bytes=used,
            utilization_percent=util,
            swap_total_bytes=pf_total if pf_total > 0 else None,
            swap_used_bytes=pf_used if pf_total > 0 else None,
            swap_utilization_percent=pf_util,
            pressure_indicator=pressure,
            source="win32/GlobalMemoryStatusEx",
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
            reg_gpus = _read_registry_gpus()
            if reg_gpus:
                return GPUMetrics(
                    gpus=tuple(reg_gpus),
                    status=CapabilityStatus.SUPPORTED,
                    note="Static adapter info from Windows registry; live utilization/temperature require nvidia-smi or vendor tooling.",
                )
            return GPUMetrics(status=CapabilityStatus.UNAVAILABLE, note="No supported GPU monitoring interface available.")
        return GPUMetrics(gpus=tuple(gpus), status=CapabilityStatus.SUPPORTED)

    def get_temperature_metrics(self) -> TemperatureMetrics:
        # Expose GPU thermal sensors if nvidia-smi is safely installed; CPU/NVMe require vendor drivers on Windows.
        gpu_metrics = self.get_gpu_metrics()
        sensors: list[TemperatureSensor] = []
        for gpu in gpu_metrics.gpus:
            if gpu.temperature_celsius is not None:
                label = gpu.model if gpu.model.casefold().startswith(gpu.vendor.casefold()) else f"{gpu.vendor} {gpu.model}"
                sensors.append(
                    TemperatureSensor(
                        name=label,
                        temperature_celsius=gpu.temperature_celsius,
                        category="gpu",
                        source=gpu.source or "nvidia-smi",
                    )
                )
        if not sensors:
            return TemperatureMetrics(
                status=CapabilityStatus.UNSUPPORTED,
                note="CPU/storage thermal sensors are not exposed by standard non-admin Win32 APIs.",
            )
        return TemperatureMetrics(
            sensors=tuple(sensors),
            status=CapabilityStatus.SUPPORTED,
            note="GPU sensor(s) only; CPU/storage temperatures require vendor drivers on Windows.",
        )

    def get_battery_metrics(self) -> BatteryMetrics:
        if os.name != "nt":
            return BatteryMetrics(status=CapabilityStatus.UNAVAILABLE, note="Not running on Windows.")

        class _SYSTEM_POWER_STATUS(ctypes.Structure):
            _fields_ = [
                ("ACLineStatus", ctypes.c_ubyte),
                ("BatteryFlag", ctypes.c_ubyte),
                ("BatteryLifePercent", ctypes.c_ubyte),
                ("SystemStatusFlag", ctypes.c_ubyte),
                ("BatteryLifeTime", wintypes.DWORD),
                ("BatteryFullLifeTime", wintypes.DWORD),
            ]

        try:
            sps = _SYSTEM_POWER_STATUS()
            if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(sps)):
                return BatteryMetrics(status=CapabilityStatus.ERROR, note="GetSystemPowerStatus failed.")
        except (AttributeError, OSError):
            return BatteryMetrics(status=CapabilityStatus.UNAVAILABLE, note="GetSystemPowerStatus unavailable.")

        ac = True if sps.ACLineStatus == 1 else (False if sps.ACLineStatus == 0 else None)
        no_battery = bool(sps.BatteryFlag & 128) or sps.BatteryFlag == 255
        if no_battery:
            return BatteryMetrics(
                battery_present=False,
                ac_connected=ac,
                charging_state="not_present",
                source="win32/GetSystemPowerStatus",
                status=CapabilityStatus.UNSUPPORTED,
                note="No battery detected (desktop/AC-only system).",
            )
        pct = float(sps.BatteryLifePercent) if 0 <= sps.BatteryLifePercent <= 100 else None
        if sps.BatteryFlag & 8:
            state = "charging"
        elif ac is False:
            state = "discharging"
        elif pct is not None and pct >= 99 and ac is True:
            state = "full"
        else:
            state = "idle"
        rem_sec = int(sps.BatteryLifeTime) if sps.BatteryLifeTime != 0xFFFFFFFF else None
        return BatteryMetrics(
            battery_present=True,
            ac_connected=ac,
            percent=pct,
            charging_state=state,
            estimated_remaining_seconds=rem_sec,
            health_percent=None,
            source="win32/GetSystemPowerStatus",
            status=CapabilityStatus.SUPPORTED,
            note="Battery health % is not exposed by GetSystemPowerStatus.",
        )

    def get_storage_metrics(self) -> StorageMetrics:
        if os.name != "nt":
            return StorageMetrics(status=CapabilityStatus.UNAVAILABLE, note="Not running on Windows.")
        partitions: list[StoragePartition] = []
        try:
            bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        except (AttributeError, OSError):
            return StorageMetrics(status=CapabilityStatus.UNAVAILABLE, note="GetLogicalDrives unavailable.")
        for idx in range(26):
            if not (bitmask & (1 << idx)):
                continue
            drive = f"{chr(65 + idx)}:\\"
            try:
                dtype = ctypes.windll.kernel32.GetDriveTypeW(drive)
            except (AttributeError, OSError):
                dtype = 3
            if dtype not in {2, 3}:  # removable, fixed
                continue
            try:
                usage = self._disk_usage(drive)
                total = int(getattr(usage, "total", 0))
                used = int(getattr(usage, "used", 0))
                free = int(getattr(usage, "free", 0))
            except (OSError, PermissionError):
                continue
            if total <= 0:
                continue
            pct = round((used / total) * 100.0, 2)
            fs_buf = ctypes.create_unicode_buffer(64)
            fs_type = "unknown"
            try:
                if ctypes.windll.kernel32.GetVolumeInformationW(drive, None, 0, None, None, None, fs_buf, len(fs_buf)):
                    fs_type = sanitize_os_text(fs_buf.value, 32) or "unknown"
            except (AttributeError, OSError):
                pass
            partitions.append(
                StoragePartition(
                    device=drive.rstrip("\\"),
                    mount_point=drive,
                    filesystem_type=fs_type,
                    total_bytes=total,
                    used_bytes=used,
                    free_bytes=free,
                    utilization_percent=pct,
                )
            )
        if not partitions:
            return StorageMetrics(status=CapabilityStatus.UNAVAILABLE, note="No accessible local storage drives found.")
        return StorageMetrics(partitions=tuple(partitions), status=CapabilityStatus.SUPPORTED)

    def get_processes(self, *, limit: int = 50) -> ProcessListMetrics:
        if os.name != "nt":
            return ProcessListMetrics(status=CapabilityStatus.UNAVAILABLE, note="Not running on Windows.")
        TH32CS_SNAPPROCESS = 0x00000002
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        class _PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        k32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi
        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap == INVALID_HANDLE_VALUE or not snap:
            return ProcessListMetrics(status=CapabilityStatus.ERROR, note="CreateToolhelp32Snapshot failed.")

        procs: list[ProcessInfo] = []
        denied = 0
        try:
            entry = _PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            ok = k32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                pid = int(entry.th32ProcessID)
                name = sanitize_os_text(entry.szExeFile, 80)
                rss: int | None = None
                exe_path: str | None = None
                handle = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                if handle:
                    try:
                        pmc = _PROCESS_MEMORY_COUNTERS()
                        pmc.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS)
                        if psapi.GetProcessMemoryInfo(handle, ctypes.byref(pmc), pmc.cb):
                            rss = int(pmc.WorkingSetSize)
                        buf_len = wintypes.DWORD(512)
                        buf = ctypes.create_unicode_buffer(512)
                        if k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(buf_len)):
                            exe_path = sanitize_os_text(buf.value, 180)
                    finally:
                        k32.CloseHandle(handle)
                else:
                    if pid not in {0, 4}:
                        denied += 1
                procs.append(
                    ProcessInfo(
                        pid=pid,
                        name=name or f"pid-{pid}",
                        executable_path=exe_path,
                        memory_rss_bytes=rss,
                        thread_count=int(entry.cntThreads),
                        parent_pid=int(entry.th32ParentProcessID),
                        status="running",
                    )
                )
                ok = k32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            k32.CloseHandle(snap)

        procs.sort(key=lambda p: (-(p.memory_rss_bytes or 0), p.pid))
        return ProcessListMetrics(
            processes=tuple(procs[: max(1, min(limit, 200))]),
            total_count=len(procs),
            access_denied_count=denied,
            status=CapabilityStatus.SUPPORTED,
            note="Command-line arguments and usernames are omitted for privacy minimization.",
        )

    def get_services(self, *, limit: int = 50) -> ServiceListMetrics:
        if os.name != "nt":
            return ServiceListMetrics(manager="none", status=CapabilityStatus.UNAVAILABLE, note="Not running on Windows.")
        SC_MANAGER_ENUMERATE_SERVICE = 0x0004
        SERVICE_WIN32 = 0x00000030
        SERVICE_STATE_ALL = 0x00000003
        SC_ENUM_PROCESS_INFO = 0
        ERROR_MORE_DATA = 234

        class _SERVICE_STATUS_PROCESS(ctypes.Structure):
            _fields_ = [
                ("dwServiceType", wintypes.DWORD),
                ("dwCurrentState", wintypes.DWORD),
                ("dwControlsAccepted", wintypes.DWORD),
                ("dwWin32ExitCode", wintypes.DWORD),
                ("dwServiceSpecificExitCode", wintypes.DWORD),
                ("dwCheckPoint", wintypes.DWORD),
                ("dwWaitHint", wintypes.DWORD),
                ("dwProcessId", wintypes.DWORD),
                ("dwServiceFlags", wintypes.DWORD),
            ]

        class _ENUM_SERVICE_STATUS_PROCESSW(ctypes.Structure):
            _fields_ = [
                ("lpServiceName", wintypes.LPWSTR),
                ("lpDisplayName", wintypes.LPWSTR),
                ("ServiceStatusProcess", _SERVICE_STATUS_PROCESS),
            ]

        state_map = {1: "stopped", 2: "starting", 3: "stopping", 4: "running", 5: "continuing", 6: "pausing", 7: "paused"}
        advapi = ctypes.windll.advapi32
        advapi.OpenSCManagerW.restype = ctypes.c_void_p
        advapi.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        advapi.CloseServiceHandle.argtypes = [ctypes.c_void_p]
        scm = advapi.OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE)
        if not scm:
            return ServiceListMetrics(
                manager="windows_scm",
                status=CapabilityStatus.PERMISSION_DENIED,
                note="Could not open Windows Service Control Manager read-only.",
            )
        services: list[ServiceInfo] = []
        try:
            bytes_needed = wintypes.DWORD(0)
            services_returned = wintypes.DWORD(0)
            resume_handle = wintypes.DWORD(0)
            advapi.EnumServicesStatusExW(
                ctypes.c_void_p(scm), SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                None, 0, ctypes.byref(bytes_needed), ctypes.byref(services_returned), ctypes.byref(resume_handle), None,
            )
            buf_size = bytes_needed.value
            if buf_size == 0:
                return ServiceListMetrics(manager="windows_scm", status=CapabilityStatus.UNAVAILABLE, note="No services returned.")
            buf = ctypes.create_string_buffer(buf_size)
            ok = advapi.EnumServicesStatusExW(
                ctypes.c_void_p(scm), SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                buf, buf_size, ctypes.byref(bytes_needed), ctypes.byref(services_returned), ctypes.byref(resume_handle), None,
            )
            if not ok and ctypes.get_last_error() not in (0, ERROR_MORE_DATA):
                pass
            arr = ctypes.cast(buf, ctypes.POINTER(_ENUM_SERVICE_STATUS_PROCESSW))
            count = min(int(services_returned.value), max(1, min(limit, 200)))
            for idx in range(count):
                item = arr[idx]
                st_code = int(item.ServiceStatusProcess.dwCurrentState)
                services.append(
                    ServiceInfo(
                        name=sanitize_os_text(item.lpServiceName or "", 100),
                        display_name=sanitize_os_text(item.lpDisplayName or "", 120),
                        state=state_map.get(st_code, "unknown"),
                    )
                )
        finally:
            advapi.CloseServiceHandle(ctypes.c_void_p(scm))
        return ServiceListMetrics(services=tuple(services), manager="windows_scm", status=CapabilityStatus.SUPPORTED)

    def get_network_metrics(self) -> NetworkMetrics:
        if os.name != "nt":
            return NetworkMetrics(status=CapabilityStatus.UNAVAILABLE, note="Not running on Windows.")

        class _GUID(ctypes.Structure):
            _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

        class _MIB_IF_ROW2(ctypes.Structure):
            _fields_ = [
                ("InterfaceLuid", ctypes.c_uint64),
                ("InterfaceIndex", wintypes.ULONG),
                ("InterfaceGuid", _GUID),
                ("Alias", wintypes.WCHAR * 257),
                ("Description", wintypes.WCHAR * 257),
                ("PhysicalAddressLength", wintypes.ULONG),
                ("PhysicalAddress", ctypes.c_ubyte * 32),
                ("PermanentPhysicalAddress", ctypes.c_ubyte * 32),
                ("Mtu", wintypes.ULONG),
                ("Type", wintypes.ULONG),
                ("TunnelType", ctypes.c_int),
                ("MediaType", ctypes.c_int),
                ("PhysicalMediumType", ctypes.c_int),
                ("AccessType", ctypes.c_int),
                ("DirectionType", ctypes.c_int),
                ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
                ("OperStatus", ctypes.c_int),
                ("AdminStatus", ctypes.c_int),
                ("MediaConnectState", ctypes.c_int),
                ("NetworkGuid", _GUID),
                ("ConnectionType", ctypes.c_int),
                ("TransmitLinkSpeed", ctypes.c_uint64),
                ("ReceiveLinkSpeed", ctypes.c_uint64),
                ("InOctets", ctypes.c_uint64),
                ("InUcastPkts", ctypes.c_uint64),
                ("InNUcastPkts", ctypes.c_uint64),
                ("InDiscards", ctypes.c_uint64),
                ("InErrors", ctypes.c_uint64),
                ("InUnknownProtos", ctypes.c_uint64),
                ("InUcastOctets", ctypes.c_uint64),
                ("InMulticastOctets", ctypes.c_uint64),
                ("InBroadcastOctets", ctypes.c_uint64),
                ("OutOctets", ctypes.c_uint64),
                ("OutUcastPkts", ctypes.c_uint64),
                ("OutNUcastPkts", ctypes.c_uint64),
                ("OutDiscards", ctypes.c_uint64),
                ("OutErrors", ctypes.c_uint64),
                ("OutUcastOctets", ctypes.c_uint64),
                ("OutMulticastOctets", ctypes.c_uint64),
                ("OutBroadcastOctets", ctypes.c_uint64),
                ("OutQLen", ctypes.c_uint64),
            ]

        try:
            iphlpapi = ctypes.windll.iphlpapi
            table_ptr = ctypes.c_void_p()
            if iphlpapi.GetIfTable2(ctypes.byref(table_ptr)) != 0 or not table_ptr:
                return NetworkMetrics(status=CapabilityStatus.ERROR, note="GetIfTable2 failed.")
            interfaces: list[NetworkInterface] = []
            try:
                num_entries = ctypes.cast(table_ptr, ctypes.POINTER(wintypes.ULONG)).contents.value
                # MIB_IF_TABLE2 aligns Table[] to 8 bytes on 64-bit Windows.
                row_offset = 8
                base_addr = table_ptr.value + row_offset
                row_size = ctypes.sizeof(_MIB_IF_ROW2)
                for idx in range(min(int(num_entries), 64)):
                    row = _MIB_IF_ROW2.from_address(base_addr + idx * row_size)
                    alias = sanitize_os_text(row.Alias, 80) or sanitize_os_text(row.Description, 80)
                    mac_len = min(int(row.PhysicalAddressLength), 32)
                    mac = ":".join(f"{row.PhysicalAddress[i]:02x}" for i in range(mac_len)) if mac_len == 6 else None
                    # OperStatus == 1 means IfOperStatusUp
                    interfaces.append(
                        NetworkInterface(
                            name=alias,
                            is_up=(int(row.OperStatus) == 1),
                            mac_address=mac,
                            bytes_received=int(row.InOctets),
                            bytes_sent=int(row.OutOctets),
                            packets_received=int(row.InUcastPkts) + int(row.InNUcastPkts),
                            packets_sent=int(row.OutUcastPkts) + int(row.OutNUcastPkts),
                            errors_in=int(row.InErrors),
                            errors_out=int(row.OutErrors),
                            drops_in=int(row.InDiscards),
                            drops_out=int(row.OutDiscards),
                        )
                    )
            finally:
                iphlpapi.FreeMibTable(table_ptr)
            # Prioritize traffic-bearing and active non-filter interfaces in display order.
            interfaces.sort(
                key=lambda i: (
                    0 if ((i.bytes_received or 0) + (i.bytes_sent or 0)) > 0 else 1,
                    0 if i.is_up else 1,
                    1 if ("LightWeight Filter" in i.name or "QoS Packet Scheduler" in i.name) else 0,
                    i.name.casefold(),
                )
            )
            return NetworkMetrics(interfaces=tuple(interfaces), status=CapabilityStatus.SUPPORTED)
        except (AttributeError, OSError, ValueError):
            return NetworkMetrics(status=CapabilityStatus.UNAVAILABLE, note="iphlpapi GetIfTable2 unavailable.")
