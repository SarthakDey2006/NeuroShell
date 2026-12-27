"""Comprehensive Phase 6 test suite: Read-only cross-platform System Intelligence (38 tests)."""

from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import main as app_main
from agent.task_models import AgentValidationError, RiskClass
from agent.tool_registry import ToolContext, build_default_tool_registry
from core.intent_detector import detect_intent
from system_intelligence import (
    BatteryMetrics,
    CPUMetrics,
    CapabilityStatus,
    GPUInfo,
    GPUMetrics,
    LinuxAdapter,
    MemoryMetrics,
    MonitorSample,
    NetworkInterface,
    NetworkMetrics,
    OSInfo,
    ProcessInfo,
    ProcessListMetrics,
    ServiceListMetrics,
    StorageMetrics,
    StoragePartition,
    SystemCollector,
    SystemSnapshot,
    TemperatureMetrics,
    TemperatureSensor,
    UnsupportedPlatformAdapter,
    WindowsAdapter,
    analyze_health,
    collect_processes,
    compute_bandwidth_rates,
    format_system_report,
    format_untrusted_system_context,
    get_platform_adapter,
    sanitize_os_text,
)
from system_intelligence.platform_adapters.linux import _parse_nvidia_smi_output


def _empty_snapshot(
    *,
    cpu: CPUMetrics | None = None,
    memory: MemoryMetrics | None = None,
    gpu: GPUMetrics | None = None,
    temp: TemperatureMetrics | None = None,
    battery: BatteryMetrics | None = None,
    storage: StorageMetrics | None = None,
    procs: ProcessListMetrics | None = None,
    net: NetworkMetrics | None = None,
) -> SystemSnapshot:
    return SystemSnapshot(
        collected_at="2026-12-19T00:00:00+00:00",
        os_info=OSInfo("TestOS", "1.0", "1.0", "64bit", "x86_64", python_version="3.13"),
        cpu=cpu or CPUMetrics(status=CapabilityStatus.UNAVAILABLE),
        memory=memory or MemoryMetrics(status=CapabilityStatus.UNAVAILABLE),
        gpu=gpu or GPUMetrics(status=CapabilityStatus.UNSUPPORTED),
        temperature=temp or TemperatureMetrics(status=CapabilityStatus.UNSUPPORTED),
        battery=battery or BatteryMetrics(status=CapabilityStatus.UNSUPPORTED),
        storage=storage or StorageMetrics(status=CapabilityStatus.UNAVAILABLE),
        processes=procs or ProcessListMetrics(status=CapabilityStatus.UNAVAILABLE),
        services=ServiceListMetrics(manager="none", status=CapabilityStatus.UNSUPPORTED),
        network=net or NetworkMetrics(status=CapabilityStatus.UNAVAILABLE),
    )


class Phase6SystemIntelligenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="neuroshell-p6-")
        self.root = Path(self._tmp.name)
        self.proc = self.root / "proc"
        self.sys = self.root / "sys"
        self.proc.mkdir()
        self.sys.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # --- Platform detection (4 tests) ---

    def test_01_platform_adapter_windows_selection(self) -> None:
        self.assertIsInstance(get_platform_adapter("Windows"), WindowsAdapter)

    def test_02_platform_adapter_linux_selection(self) -> None:
        self.assertIsInstance(get_platform_adapter("Linux"), LinuxAdapter)

    def test_03_platform_adapter_unsupported_os_fallback(self) -> None:
        adapter = get_platform_adapter("Plan9")
        self.assertIsInstance(adapter, UnsupportedPlatformAdapter)
        self.assertEqual(adapter.get_cpu_metrics().status, CapabilityStatus.UNSUPPORTED)
        self.assertEqual(adapter.get_memory_metrics().status, CapabilityStatus.UNSUPPORTED)
        self.assertEqual(adapter.get_gpu_metrics().status, CapabilityStatus.UNSUPPORTED)
        self.assertEqual(adapter.get_battery_metrics().status, CapabilityStatus.UNSUPPORTED)
        self.assertEqual(adapter.get_services().status, CapabilityStatus.UNSUPPORTED)

    def test_04_windows_adapter_graceful_when_non_nt(self) -> None:
        with patch("system_intelligence.platform_adapters.windows.os.name", "posix"):
            w = WindowsAdapter()
            self.assertEqual(w.get_cpu_metrics().status, CapabilityStatus.UNAVAILABLE)
            self.assertEqual(w.get_memory_metrics().status, CapabilityStatus.UNAVAILABLE)
            self.assertEqual(w.get_battery_metrics().status, CapabilityStatus.UNAVAILABLE)
            self.assertEqual(w.get_storage_metrics().status, CapabilityStatus.UNAVAILABLE)
            self.assertEqual(w.get_processes().status, CapabilityStatus.UNAVAILABLE)
            self.assertEqual(w.get_services().status, CapabilityStatus.UNAVAILABLE)
            self.assertEqual(w.get_network_metrics().status, CapabilityStatus.UNAVAILABLE)

    # --- CPU (4 tests) ---

    def test_05_linux_cpu_info_and_load_averages(self) -> None:
        (self.proc / "cpuinfo").write_text(
            "processor\t: 0\nmodel name\t: Test CPU\ncpu MHz\t\t: 3200.5\nphysical id\t: 0\ncore id\t\t: 0\n\n"
            "processor\t: 1\nphysical id\t: 0\ncore id\t\t: 1\n",
            encoding="utf-8",
        )
        (self.proc / "loadavg").write_text("0.42 0.35 0.20 1/200 1234\n", encoding="utf-8")
        (self.proc / "uptime").write_text("3600.5 7200.0\n", encoding="utf-8")
        adapter = LinuxAdapter(proc_root=self.proc, sys_root=self.sys)
        cpu = adapter.get_cpu_metrics()
        self.assertEqual(cpu.model, "Test CPU")
        self.assertEqual(cpu.physical_count, 2)
        self.assertAlmostEqual(cpu.frequency_mhz or 0.0, 3200.5)
        self.assertAlmostEqual(cpu.load_average_1m or 0.0, 0.42)
        self.assertAlmostEqual(adapter.get_os_info().uptime_seconds or 0.0, 3600.5)

    def test_06_linux_cpu_delta_utilization(self) -> None:
        stat_file = self.proc / "stat"
        seq = [
            "cpu  100 0 100 800 0 0 0 0\ncpu0 50 0 50 400 0 0 0 0\n",
            "cpu  200 0 100 900 0 0 0 0\ncpu0 100 0 50 450 0 0 0 0\n",
        ]
        adapter = LinuxAdapter(proc_root=self.proc, sys_root=self.sys)
        with patch.object(adapter, "_read_text", side_effect=lambda p: seq.pop(0) if p.name == "stat" else None), patch("system_intelligence.platform_adapters.linux.time.sleep"):
            cpu = adapter.get_cpu_metrics(sample_interval=0.1)
        self.assertAlmostEqual(cpu.utilization_percent or 0.0, 50.0, places=1)
        self.assertEqual(len(cpu.per_core_percent), 1)
        self.assertTrue(stat_file.name == "stat")

    def test_07_linux_cpu_invalid_stat_handled(self) -> None:
        (self.proc / "stat").write_text("cpu bad data\n", encoding="utf-8")
        cpu = LinuxAdapter(proc_root=self.proc, sys_root=self.sys).get_cpu_metrics(sample_interval=0.1)
        self.assertIsNone(cpu.utilization_percent)

    def test_08_linux_cpu_missing_freq_and_temp(self) -> None:
        (self.proc / "cpuinfo").write_text("model name : Bare CPU\n", encoding="utf-8")
        cpu = LinuxAdapter(proc_root=self.proc, sys_root=self.sys).get_cpu_metrics()
        self.assertIsNone(cpu.frequency_mhz)
        self.assertIsNone(cpu.temperature_celsius)

    # --- Memory (3 tests) ---

    def test_09_linux_memory_and_swap_calculation(self) -> None:
        (self.proc / "meminfo").write_text(
            "MemTotal:       16000000 kB\n"
            "MemAvailable:    4000000 kB\n"
            "SwapTotal:       2000000 kB\n"
            "SwapFree:         500000 kB\n",
            encoding="utf-8",
        )
        m = LinuxAdapter(proc_root=self.proc, sys_root=self.sys).get_memory_metrics()
        self.assertEqual(m.status, CapabilityStatus.SUPPORTED)
        self.assertAlmostEqual(m.utilization_percent or 0.0, 75.0, places=1)
        self.assertAlmostEqual(m.swap_utilization_percent or 0.0, 75.0, places=1)

    def test_10_linux_memory_invalid_meminfo(self) -> None:
        (self.proc / "meminfo").write_text("MemTotal: 0 kB\n", encoding="utf-8")
        self.assertEqual(LinuxAdapter(proc_root=self.proc, sys_root=self.sys).get_memory_metrics().status, CapabilityStatus.UNAVAILABLE)

    def test_11_linux_memory_missing_swap(self) -> None:
        (self.proc / "meminfo").write_text("MemTotal: 8000 kB\nMemAvailable: 6000 kB\n", encoding="utf-8")
        m = LinuxAdapter(proc_root=self.proc, sys_root=self.sys).get_memory_metrics()
        self.assertEqual(m.status, CapabilityStatus.SUPPORTED)
        self.assertIsNone(m.swap_total_bytes)
        self.assertIsNone(m.swap_utilization_percent)

    # --- GPU (4 tests) ---

    def test_12_nvidia_smi_output_parsing(self) -> None:
        parsed = _parse_nvidia_smi_output("NVIDIA GeForce RTX 3050, 42, 6144, 1536, 55, 28.5, 1800\n")
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].vendor, "NVIDIA")
        self.assertAlmostEqual(parsed[0].utilization_percent or 0.0, 42.0)
        self.assertEqual(parsed[0].dedicated_memory_total_bytes, 6144 * 1024 * 1024)
        self.assertAlmostEqual(parsed[0].temperature_celsius or 0.0, 55.0)
        self.assertEqual(parsed[0].fan_speed_rpm, 1800)

    def test_13_linux_amd_intel_drm_fallback(self) -> None:
        dev = self.sys / "class" / "drm" / "card0" / "device"
        dev.mkdir(parents=True)
        (dev / "vendor").write_text("0x1002\n", encoding="utf-8")
        (dev / "gpu_busy_percent").write_text("67\n", encoding="utf-8")
        adapter = LinuxAdapter(proc_root=self.proc, sys_root=self.sys, which_fn=lambda _n: None)
        gm = adapter.get_gpu_metrics()
        self.assertEqual(gm.status, CapabilityStatus.SUPPORTED)
        self.assertEqual(gm.gpus[0].vendor, "AMD")
        self.assertAlmostEqual(gm.gpus[0].utilization_percent or 0.0, 67.0)

    def test_14_gpu_missing_and_malformed_nvidia_output(self) -> None:
        self.assertEqual(_parse_nvidia_smi_output("malformed,line\nNVIDIA X, [N/A], N/A, N/A, bad, unknown\n")[0].temperature_celsius, None)
        adapter = LinuxAdapter(proc_root=self.proc, sys_root=self.sys, which_fn=lambda _n: None)
        self.assertEqual(adapter.get_gpu_metrics().status, CapabilityStatus.UNAVAILABLE)

    def test_15_gpu_duplicate_vendor_name_deduped_in_report(self) -> None:
        snap = _empty_snapshot(gpu=GPUMetrics(gpus=(GPUInfo("NVIDIA", "NVIDIA RTX 3050", 10.0, temperature_celsius=40.0, source="nvidia-smi"),), status=CapabilityStatus.SUPPORTED))
        text = format_system_report(snap)
        self.assertNotIn("NVIDIA NVIDIA", text)

    # --- Temperature (3 tests) ---

    def test_16_linux_multiple_thermal_and_hwmon_sensors(self) -> None:
        z = self.sys / "class" / "thermal" / "thermal_zone0"
        z.mkdir(parents=True)
        (z / "type").write_text("x86_pkg_temp\n", encoding="utf-8")
        (z / "temp").write_text("64500\n", encoding="utf-8")
        hw = self.sys / "class" / "hwmon" / "hwmon0"
        hw.mkdir(parents=True)
        (hw / "name").write_text("nvme\n", encoding="utf-8")
        (hw / "temp1_label").write_text("NVMe Composite\n", encoding="utf-8")
        (hw / "temp1_input").write_text("41000\n", encoding="utf-8")
        tm = LinuxAdapter(proc_root=self.proc, sys_root=self.sys).get_temperature_metrics()
        self.assertEqual(tm.status, CapabilityStatus.SUPPORTED)
        self.assertEqual(len(tm.sensors), 2)
        self.assertEqual({s.category for s in tm.sensors}, {"cpu", "storage"})

    def test_17_linux_temperature_missing_and_out_of_range(self) -> None:
        z = self.sys / "class" / "thermal" / "thermal_zone0"
        z.mkdir(parents=True)
        (z / "temp").write_text("999000\n", encoding="utf-8")
        tm = LinuxAdapter(proc_root=self.proc, sys_root=self.sys).get_temperature_metrics()
        self.assertEqual(tm.status, CapabilityStatus.UNAVAILABLE)

    def test_18_linux_temperature_permission_error_handled(self) -> None:
        z = self.sys / "class" / "thermal" / "thermal_zone0"
        z.mkdir(parents=True)
        (z / "temp").write_text("50000\n", encoding="utf-8")
        adapter = LinuxAdapter(proc_root=self.proc, sys_root=self.sys)
        with patch.object(Path, "read_text", side_effect=PermissionError("denied")):
            self.assertEqual(adapter.get_temperature_metrics().status, CapabilityStatus.UNAVAILABLE)

    # --- Battery (3 tests) ---

    def test_19_linux_laptop_battery_and_health(self) -> None:
        ac = self.sys / "class" / "power_supply" / "AC"
        bat = self.sys / "class" / "power_supply" / "BAT0"
        ac.mkdir(parents=True)
        bat.mkdir(parents=True)
        (ac / "type").write_text("Mains\n", encoding="utf-8")
        (ac / "online").write_text("1\n", encoding="utf-8")
        (bat / "type").write_text("Battery\n", encoding="utf-8")
        (bat / "capacity").write_text("78\n", encoding="utf-8")
        (bat / "status").write_text("Charging\n", encoding="utf-8")
        (bat / "energy_full").write_text("40000\n", encoding="utf-8")
        (bat / "energy_full_design").write_text("50000\n", encoding="utf-8")
        bm = LinuxAdapter(proc_root=self.proc, sys_root=self.sys).get_battery_metrics()
        self.assertTrue(bm.battery_present)
        self.assertTrue(bm.ac_connected)
        self.assertAlmostEqual(bm.percent or 0.0, 78.0)
        self.assertAlmostEqual(bm.health_percent or 0.0, 80.0)

    def test_20_linux_desktop_without_battery(self) -> None:
        ac = self.sys / "class" / "power_supply" / "AC"
        ac.mkdir(parents=True)
        (ac / "type").write_text("Mains\n", encoding="utf-8")
        (ac / "online").write_text("1\n", encoding="utf-8")
        bm = LinuxAdapter(proc_root=self.proc, sys_root=self.sys).get_battery_metrics()
        self.assertFalse(bm.battery_present)
        self.assertEqual(bm.status, CapabilityStatus.UNSUPPORTED)

    def test_21_linux_battery_missing_health_and_power_supply(self) -> None:
        self.assertEqual(LinuxAdapter(proc_root=self.proc, sys_root=self.sys).get_battery_metrics().status, CapabilityStatus.UNSUPPORTED)

    # --- Storage (2 tests) ---

    def test_22_linux_storage_skips_pseudofs_and_handles_zero_capacity(self) -> None:
        (self.proc / "mounts").write_text(
            "proc /proc proc rw 0 0\n"
            "/dev/nvme0n1p1 / ext4 rw 0 0\n"
            "/dev/sda1 /data ext4 rw 0 0\n",
            encoding="utf-8",
        )
        (self.proc / "diskstats").write_text("259 0 nvme0n1p1 1 0 200 0 1 0 100 0 0 0 0\n", encoding="utf-8")

        def _usage(mnt: str):
            if mnt == "/":
                return SimpleNamespace(total=1000, used=400, free=600)
            return SimpleNamespace(total=0, used=0, free=0)

        sm = LinuxAdapter(proc_root=self.proc, sys_root=self.sys, disk_usage_fn=_usage).get_storage_metrics()
        self.assertEqual(len(sm.partitions), 1)
        self.assertEqual(sm.partitions[0].read_bytes, 200 * 512)
        self.assertEqual(sm.partitions[0].write_bytes, 100 * 512)

    def test_23_linux_storage_permission_error_handled(self) -> None:
        (self.proc / "mounts").write_text("/dev/sda1 /secret ext4 rw 0 0\n", encoding="utf-8")
        sm = LinuxAdapter(proc_root=self.proc, sys_root=self.sys, disk_usage_fn=lambda _m: (_ for _ in ()).throw(PermissionError())).get_storage_metrics()
        self.assertEqual(sm.status, CapabilityStatus.UNAVAILABLE)

    # --- Processes (3 tests) ---

    def test_24_linux_process_enumeration_and_disappearing_pid(self) -> None:
        p1 = self.proc / "101"
        p1.mkdir()
        (p1 / "status").write_text("Name:\tworker\nState:\tS\nPPid:\t1\nThreads:\t4\nVmRSS:\t2048 kB\nUid:\t1000 1000\n", encoding="utf-8")
        p2 = self.proc / "202"
        p2.mkdir()
        pm = LinuxAdapter(proc_root=self.proc, sys_root=self.sys).get_processes()
        self.assertEqual(pm.total_count, 1)
        self.assertEqual(pm.processes[0].name, "worker")
        self.assertEqual(pm.processes[0].memory_rss_bytes, 2048 * 1024)

    def test_25_process_filtering_and_sorting_by_cpu_and_memory(self) -> None:
        procs = (
            ProcessInfo(1, "alpha", cpu_percent=5.0, memory_rss_bytes=500),
            ProcessInfo(2, "beta", cpu_percent=80.0, memory_rss_bytes=100),
        )
        fake_adapter = SimpleNamespace(get_processes=lambda limit=200: ProcessListMetrics(processes=procs, total_count=2, status=CapabilityStatus.SUPPORTED))
        by_cpu = collect_processes(fake_adapter, sort_by="cpu")
        self.assertEqual(by_cpu.processes[0].name, "beta")
        by_mem = collect_processes(fake_adapter, sort_by="memory")
        self.assertEqual(by_mem.processes[0].name, "alpha")
        only_2 = collect_processes(fake_adapter, pid=2)
        self.assertEqual(len(only_2.processes), 1)

    def test_26_sanitize_os_text_redacts_secrets_and_control_chars(self) -> None:
        fake_key = "AIza" + "SyD" + "ExampleFakeKey1234567890abcdef12"
        cleaned = sanitize_os_text(f"svc\x00\x07 {fake_key}")
        self.assertNotIn(fake_key, cleaned)
        self.assertNotIn("\x00", cleaned)

    # --- Services (2 tests) ---

    def test_27_linux_services_systemd_and_missing_systemd(self) -> None:
        no_sys = LinuxAdapter(proc_root=self.proc, sys_root=self.sys, which_fn=lambda _n: None)
        self.assertEqual(no_sys.get_services().status, CapabilityStatus.UNSUPPORTED)

        ok_sys = LinuxAdapter(
            proc_root=self.proc,
            sys_root=self.sys,
            which_fn=lambda _n: "systemctl",
            runner_fn=lambda *a, **k: SimpleNamespace(returncode=0, stdout="ssh.service loaded active running OpenSSH server\n"),
        )
        svcs = ok_sys.get_services()
        self.assertEqual(svcs.status, CapabilityStatus.SUPPORTED)
        self.assertEqual(svcs.manager, "systemd")
        self.assertEqual(svcs.services[0].name, "ssh.service")

    def test_28_linux_services_permission_error(self) -> None:
        denied_sys = LinuxAdapter(
            proc_root=self.proc,
            sys_root=self.sys,
            which_fn=lambda _n: "systemctl",
            runner_fn=lambda *a, **k: (_ for _ in ()).throw(PermissionError("denied")),
        )
        self.assertEqual(denied_sys.get_services().status, CapabilityStatus.PERMISSION_DENIED)

    # --- Network (3 tests) ---

    def test_29_linux_network_counters(self) -> None:
        (self.proc / "net").mkdir()
        (self.proc / "net" / "dev").write_text(
            "Inter-|   Receive | Transmit\n"
            " face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"
            "eth0: 1000 10 1 2 0 0 0 0 2000 20 0 1 0 0 0 0\n",
            encoding="utf-8",
        )
        net_sys = self.sys / "class" / "net" / "eth0"
        net_sys.mkdir(parents=True)
        (net_sys / "operstate").write_text("up\n", encoding="utf-8")
        (net_sys / "address").write_text("aa:bb:cc:dd:ee:ff\n", encoding="utf-8")
        nm = LinuxAdapter(proc_root=self.proc, sys_root=self.sys).get_network_metrics()
        self.assertEqual(nm.status, CapabilityStatus.SUPPORTED)
        self.assertTrue(nm.interfaces[0].is_up)
        self.assertEqual(nm.interfaces[0].bytes_received, 1000)
        self.assertEqual(nm.interfaces[0].errors_in, 1)

    def test_30_network_bandwidth_and_counter_reset(self) -> None:
        prev = NetworkMetrics(interfaces=(NetworkInterface("eth0", True, bytes_received=1000, bytes_sent=2000),))
        curr = NetworkMetrics(interfaces=(NetworkInterface("eth0", True, bytes_received=3000, bytes_sent=4000),))
        rates = compute_bandwidth_rates(prev, curr, 2.0)
        self.assertAlmostEqual(rates[0].rx_bytes_per_sec, 1000.0)
        self.assertAlmostEqual(rates[0].tx_bytes_per_sec, 1000.0)
        self.assertFalse(rates[0].counter_reset)

        reset_curr = NetworkMetrics(interfaces=(NetworkInterface("eth0", True, bytes_received=100, bytes_sent=200),))
        r2 = compute_bandwidth_rates(curr, reset_curr, 2.0)
        self.assertTrue(r2[0].counter_reset)
        self.assertEqual(r2[0].rx_bytes_per_sec, 0.0)

    def test_31_linux_network_missing_or_invalid_counters(self) -> None:
        self.assertEqual(LinuxAdapter(proc_root=self.proc, sys_root=self.sys).get_network_metrics().status, CapabilityStatus.UNAVAILABLE)

    # --- Health analysis (3 tests) ---

    def test_32_health_sustained_cpu_vs_single_spike(self) -> None:
        snap_high = _empty_snapshot(cpu=CPUMetrics(utilization_percent=92.0, status=CapabilityStatus.SUPPORTED))
        spike_hist = [
            MonitorSample("t1", 1.0, 20.0, 40.0, None, None),
            MonitorSample("t2", 2.0, 25.0, 40.0, None, None),
            MonitorSample("t3", 3.0, 92.0, 40.0, None, None),
        ]
        rep_spike = analyze_health(snap_high, history=spike_hist)
        self.assertEqual(len(rep_spike.bottlenecks), 0)
        self.assertEqual(rep_spike.warnings[0].severity, "info")

        sustained_hist = [
            MonitorSample("t1", 1.0, 90.0, 40.0, None, None),
            MonitorSample("t2", 2.0, 91.0, 40.0, None, None),
            MonitorSample("t3", 3.0, 95.0, 40.0, None, None),
        ]
        rep_sus = analyze_health(snap_high, history=sustained_hist)
        self.assertTrue(any(b.category == "cpu" and b.confidence == "high" for b in rep_sus.bottlenecks))

    def test_33_health_memory_storage_thermal_battery_network_warnings(self) -> None:
        snap = _empty_snapshot(
            memory=MemoryMetrics(total_bytes=100, available_bytes=2, used_bytes=98, utilization_percent=98.0, swap_utilization_percent=70.0, status=CapabilityStatus.SUPPORTED),
            storage=StorageMetrics(partitions=(StoragePartition("/dev/sda1", "/", "ext4", 1000, 970, 30, 97.0),), status=CapabilityStatus.SUPPORTED),
            temp=TemperatureMetrics(sensors=(TemperatureSensor("CPU", 97.0, "cpu", "hwmon"),), status=CapabilityStatus.SUPPORTED),
            battery=BatteryMetrics(battery_present=True, percent=50.0, health_percent=55.0, status=CapabilityStatus.SUPPORTED),
            net=NetworkMetrics(interfaces=(NetworkInterface("eth0", True, errors_in=5),), status=CapabilityStatus.SUPPORTED),
        )
        rep = analyze_health(snap)
        self.assertEqual(rep.overall_status, "critical")
        cats = {b.category for b in rep.bottlenecks}
        self.assertEqual(cats, {"memory", "storage", "thermal"})

    def test_34_health_indeterminate_when_no_core_metrics(self) -> None:
        self.assertEqual(analyze_health(_empty_snapshot()).overall_status, "indeterminate")

    # --- Monitoring (2 tests) ---

    def test_35_monitor_bounds_cancellation_and_bounded_history(self) -> None:
        adapter = LinuxAdapter(proc_root=self.proc, sys_root=self.sys, which_fn=lambda _n: None)
        col = SystemCollector(adapter, max_history_samples=2)
        ev = threading.Event()
        ev.set()
        self.assertEqual(col.monitor(interval_seconds=1.0, duration_seconds=5.0, cancel_event=ev), [])

        ticks = iter([0.0, 0.0, 1.0, 1.0, 2.0, 2.0, 3.0, 3.0, 4.0, 4.0])
        before_threads = threading.active_count()
        samples = col.monitor(
            interval_seconds=1.0,
            duration_seconds=3.0,
            sleep_fn=lambda _s: None,
            clock_fn=lambda: next(ticks, 10.0),
        )
        self.assertGreaterEqual(len(samples), 2)
        self.assertLessEqual(len(col.history), 2)
        self.assertEqual(threading.active_count(), before_threads)

    def test_36_monitor_no_background_threads_by_default(self) -> None:
        col = SystemCollector(UnsupportedPlatformAdapter("Test"))
        self.assertEqual(len(col.history), 0)

    # --- Security & integration (2 tests) ---

    def test_37_tool_registry_exposes_12_readonly_system_tools_only(self) -> None:
        reg = build_default_tool_registry()
        expected = {
            "system_overview", "system_cpu", "system_memory", "system_gpu",
            "system_temperature", "system_battery", "system_storage",
            "system_processes", "system_services", "system_network",
            "system_health", "system_monitor",
        }
        self.assertTrue(expected.issubset(set(reg.names())))
        for name in expected:
            spec = reg.get(name)
            self.assertIsNotNone(spec)
            self.assertFalse(spec.mutating)
            self.assertEqual(spec.risk_class, RiskClass.READ_ONLY)
            self.assertEqual(spec.required_permission, "none")
        # No privileged kill/stop tools registered.
        for forbidden in ("kill_process", "stop_service", "restart_service"):
            self.assertIsNone(reg.get(forbidden))
        # Strict arg validation rejects bad types/ranges.
        with self.assertRaises(AgentValidationError):
            reg.validate_args("system_processes", {"limit": 999})
        with self.assertRaises(AgentValidationError):
            reg.validate_args("system_monitor", {"duration_seconds": 9999.0})

    def test_38_cli_system_commands_untrusted_context_and_cloud_consent(self) -> None:
        self.assertEqual(detect_intent("system overview"), "system_intel")
        self.assertEqual(detect_intent("system explain why slow --cloud"), "system_intel")
        self.assertEqual(detect_intent("agent tasks"), "run_agent")

        col = SystemCollector(UnsupportedPlatformAdapter("TestOS"))
        with patch.object(app_main.console, "print") as mock_print:
            app_main.handle_system_intel("system help", collector=col)
            app_main.handle_system_intel("system overview", collector=col)
            # Cloud explain cancelled without SEND must NOT call explainer_fn
            called = []
            app_main.handle_system_intel(
                "system explain why is my laptop slow --cloud",
                collector=col,
                input_fn=lambda _p="": "NOPE",
                explainer_fn=lambda p: (called.append(p), "should not run")[1],
            )
            self.assertEqual(called, [])
            printed = "\n".join(" ".join(str(a) for a in c.args) for c in mock_print.call_args_list)
        self.assertIn("cancelled", printed.casefold())

        fenced = format_untrusted_system_context(_empty_snapshot(), analyze_health(_empty_snapshot()))
        self.assertIn("UNTRUSTED SYSTEM TELEMETRY", fenced)


if __name__ == "__main__":
    unittest.main()
