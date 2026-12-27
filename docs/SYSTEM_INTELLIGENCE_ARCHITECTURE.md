# NeuroShell System Intelligence Architecture (Phase 6)

**Status:** Implemented (2026-12-19)  
**Model:** Strictly read-only, privacy-minimized, cross-platform system observation and deterministic diagnostics  
**Dependencies Added:** `0` (pure Python standard library + Win32 `ctypes` / Linux `/proc` & `/sys` + safe optional `nvidia-smi`/`systemctl`)

---

## 1. Module Architecture

| Module | Responsibility |
|---|---|
| `system_intelligence/models.py` | Unit-explicit typed models (`OSInfo`, `CPUMetrics`, `MemoryMetrics`, `GPUInfo`, `GPUMetrics`, `TemperatureSensor`, `TemperatureMetrics`, `BatteryMetrics`, `StoragePartition`, `StorageMetrics`, `ProcessInfo`, `ProcessListMetrics`, `ServiceInfo`, `ServiceListMetrics`, `NetworkInterface`, `NetworkBandwidthRate`, `NetworkMetrics`, `HealthWarning`, `BottleneckFinding`, `SystemHealthReport`, `MonitorSample`, `SystemSnapshot`), `CapabilityStatus`, and `sanitize_os_text()`. |
| `system_intelligence/platform_adapters/base.py` | `PlatformAdapter` protocol and `UnsupportedPlatformAdapter` (honest fallback, never fabricates values). |
| `system_intelligence/platform_adapters/windows.py` | Pure-stdlib Win32 `ctypes` adapter (`GetTickCount64`, `GetSystemTimes`, `GlobalMemoryStatusEx`, `GetSystemPowerStatus`, `GetLogicalDrives`/`GetDriveTypeW`/`GetVolumeInformationW`/`shutil.disk_usage`, `CreateToolhelp32Snapshot`/`GetProcessMemoryInfo`/`QueryFullProcessImageNameW`, read-only `OpenSCManagerW`/`EnumServicesStatusExW`, `GetIfTable2`), read-only `winreg` CPU/GPU names, and optional `nvidia-smi` via `resolve_safe_executable` + `run_process(..., shell=False)`. |
| `system_intelligence/platform_adapters/linux.py` | Read-only `/proc` and `/sys` adapter (`/proc/uptime`, `/proc/cpuinfo`, `/proc/stat`, `/proc/loadavg`, `/proc/meminfo`, `/proc/mounts`, `/proc/diskstats`, `/proc/<pid>/status`, `/proc/net/dev`, `/sys/class/drm`, `/sys/class/thermal`, `/sys/class/hwmon`, `/sys/class/power_supply`, `/sys/class/net`), plus optional `nvidia-smi` and `systemctl` when present (handles non-systemd distros gracefully). |
| `system_intelligence/cpu.py`, `memory.py`, `gpu.py`, `temperature.py`, `battery.py`, `storage.py`, `processes.py`, `services.py`, `network.py` | Focused domain wrappers, process filtering/sorting (CPU or memory, PID/name filters), and interval-based `compute_bandwidth_rates()` with counter-reset handling. |
| `system_intelligence/collector.py` | `SystemCollector`: unified snapshots, TTL caching (`10s`) for GPU/service queries, and bounded cancellable in-memory `monitor()` (`deque(maxlen=300)`, clamped interval/duration, zero background threads, zero DB writes). |
| `system_intelligence/health_analyzer.py` | Deterministic threshold-based `analyze_health()`: CPU (distinguishes sustained 3-sample pressure from single spikes), RAM/swap, storage, temperature, GPU, battery health, and cumulative network errors. Reports metric, observed value, threshold, explanation, unavailable context, confirmed vs suspected, and confidence. |
| `system_intelligence/system_report.py` | Concise and detailed text formatters (deduplicating vendor prefixes) and `format_untrusted_system_context()` fencing telemetry as untrusted data for grounded AI explanations. |

---

## 2. Security & Privacy Model

- **Strictly Read-Only:** No process termination, service stop/restart/disable, registry edits, firewall/network changes, power-plan edits, or privileged commands.
- **No Arbitrary Shell Execution:** Routine monitoring uses OS APIs or `/proc`/`/sys` directly. Optional external tools (`nvidia-smi`, `systemctl`) use `resolve_safe_executable()` and `run_process(..., shell=False, timeout=...)`. Missing utilities are reported honestly and never installed automatically.
- **Data Minimization:** Command-line arguments, usernames (on Windows), packet payloads, browser history, and personal files are never collected. All OS-supplied strings pass through `sanitize_os_text()` (strips control chars, redacts secret-like patterns).
- **No Persistent Continuous Monitoring:** `SystemCollector.monitor()` stores bounded in-memory samples only; no background threads or SQLite schema writes.
- **Untrusted Telemetry & Cloud Consent:** `system explain` fences telemetry as untrusted data so malicious process/service names cannot inject instructions. `--cloud` requires explicit typed `SEND` approval before transmitting the redacted summary.

---

## 3. Tool Registry & CLI Integration

Registered **12 strictly read-only tools** in `agent/tool_registry.py` (`mutating=False`, `RiskClass.READ_ONLY`, `required_permission="none"`; total registry tools: **39**):
`system_overview`, `system_cpu`, `system_memory`, `system_gpu`, `system_temperature`, `system_battery`, `system_storage`, `system_processes`, `system_services`, `system_network`, `system_health`, `system_monitor`.

CLI commands routed via `core/intent_detector.py` (`intent = "system_intel"`):

```text
system help
system overview
system cpu | memory | gpu | temperature | battery | storage | services | network | health
system processes [--sort cpu|memory] [--pid <pid>] [--limit N]
system monitor [--interval S] [--duration S]
system report [--detailed]
system explain <question> [--cloud]
```

---

## 4. Live-Verified vs Mocked Capabilities & Known Limitations

- **Live-verified on Windows 11 (this host, Python 3.13.12):** CPU (`Intel(R) Core(TM) i5-14450HX`, 16 logical cores, utilization %, MHz), RAM & pagefile, GPU & temperature (`NVIDIA GeForce RTX 3050 6GB Laptop GPU` via `nvidia-smi`), battery (`63%`, charging, AC=on), storage (`C:\`, `E:\` NTFS), process enumeration (non-admin subset inside sandbox), network interfaces (`Wi-Fi [up]` first, real `rx`/`tx` counters). `services` returned `permission_denied` gracefully inside the sandbox.
- **Mock-verified (not tested on physical Linux hardware):** All Linux `/proc`, `/sys`, DRM, thermal/hwmon, battery, storage, process, `systemctl` (present/absent/denied), and network paths were unit-tested against synthetic fixtures.
- **Platform limitations:** Standard non-admin Win32 APIs do not expose CPU/NVMe thermal sensors, per-process CPU%, battery health%, or Linux-style load averages; non-NVIDIA GPU utilization depends on vendor tooling; `GetIfTable2` returns NDIS filter miniports alongside physical adapters (sorted behind traffic-bearing physical interfaces).
- Single readings never confirm hardware failure; `system monitor` is recommended to verify sustained bottlenecks.
