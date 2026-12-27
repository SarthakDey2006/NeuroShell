"""Unified read-only system collector with TTL caching and bounded cancellable monitoring."""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from typing import Callable

from system_intelligence.battery import collect_battery
from system_intelligence.cpu import collect_cpu
from system_intelligence.gpu import collect_gpu
from system_intelligence.memory import collect_memory
from system_intelligence.models import (
    CapabilityStatus,
    CollectionIssue,
    MonitorSample,
    SystemSnapshot,
    utc_now_iso,
)
from system_intelligence.network import collect_network, compute_bandwidth_rates
from system_intelligence.platform_adapters import PlatformAdapter, get_platform_adapter
from system_intelligence.processes import collect_processes
from system_intelligence.services import collect_services
from system_intelligence.storage import collect_storage
from system_intelligence.temperature import collect_temperature


DEFAULT_MONITOR_INTERVAL_SECONDS = 2.0
DEFAULT_MONITOR_DURATION_SECONDS = 10.0
MAX_MONITOR_DURATION_SECONDS = 300.0
MAX_HISTORY_SAMPLES = 300


class SystemCollector:
    """Coordinates read-only metric collection without background daemons or DB writes."""

    def __init__(
        self,
        adapter: PlatformAdapter | None = None,
        *,
        hardware_cache_ttl_seconds: float = 10.0,
        max_history_samples: int = MAX_HISTORY_SAMPLES,
    ) -> None:
        self.adapter = adapter or get_platform_adapter()
        self.hardware_cache_ttl_seconds = max(0.0, float(hardware_cache_ttl_seconds))
        self.history: deque[MonitorSample] = deque(maxlen=max(1, min(max_history_samples, 1000)))
        self._gpu_cache: tuple[float, object] | None = None
        self._services_cache: tuple[float, object] | None = None

    def _cached_gpu(self):
        now = time.monotonic()
        if self._gpu_cache and (now - self._gpu_cache[0]) < self.hardware_cache_ttl_seconds:
            return self._gpu_cache[1]
        val = collect_gpu(self.adapter)
        self._gpu_cache = (now, val)
        return val

    def _cached_services(self, limit: int = 50):
        now = time.monotonic()
        if self._services_cache and (now - self._services_cache[0]) < self.hardware_cache_ttl_seconds:
            return self._services_cache[1]
        val = collect_services(self.adapter, limit=limit)
        self._services_cache = (now, val)
        return val

    def snapshot(
        self,
        *,
        sample_interval: float = 0.0,
        include_processes: bool = True,
        include_services: bool = False,
        process_limit: int = 15,
        service_limit: int = 50,
    ) -> SystemSnapshot:
        os_info = self.adapter.get_os_info()
        cpu = collect_cpu(self.adapter, sample_interval=sample_interval)
        mem = collect_memory(self.adapter)
        gpu = self._cached_gpu()
        temp = collect_temperature(self.adapter)
        bat = collect_battery(self.adapter)
        storage = collect_storage(self.adapter)
        procs = (
            collect_processes(self.adapter, limit=process_limit)
            if include_processes
            else collect_processes(self.adapter, limit=1)
        )
        svcs = self._cached_services(limit=service_limit) if include_services else collect_services(self.adapter, limit=1)
        net = collect_network(self.adapter)

        issues: list[CollectionIssue] = []
        unsupported: list[str] = []
        checks = (
            ("cpu", cpu.status, cpu.note),
            ("memory", mem.status, mem.note),
            ("gpu", gpu.status, gpu.note),
            ("temperature", temp.status, temp.note),
            ("battery", bat.status, bat.note),
            ("storage", storage.status, storage.note),
            ("processes", procs.status, procs.note),
            ("services", svcs.status, svcs.note),
            ("network", net.status, net.note),
        )
        for name, st, note in checks:
            if st is CapabilityStatus.UNSUPPORTED:
                unsupported.append(name)
            elif st in {CapabilityStatus.PERMISSION_DENIED, CapabilityStatus.ERROR, CapabilityStatus.UNAVAILABLE}:
                issues.append(CollectionIssue(subsystem=name, status=st, message=note or st.value))

        return SystemSnapshot(
            collected_at=utc_now_iso(),
            os_info=os_info,
            cpu=cpu,
            memory=mem,
            gpu=gpu,
            temperature=temp,
            battery=bat,
            storage=storage,
            processes=procs,
            services=svcs,
            network=net,
            issues=tuple(issues),
            unsupported=tuple(unsupported),
        )

    def monitor(
        self,
        *,
        interval_seconds: float = DEFAULT_MONITOR_INTERVAL_SECONDS,
        duration_seconds: float = DEFAULT_MONITOR_DURATION_SECONDS,
        cancel_event: threading.Event | None = None,
        sample_cb: Callable[[MonitorSample], None] | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> list[MonitorSample]:
        """Collect bounded, cancellable, in-memory time-series samples (no background thread)."""
        if isinstance(interval_seconds, bool) or isinstance(duration_seconds, bool):
            raise ValueError("interval_seconds and duration_seconds must be finite positive numbers.")
        raw_interval = float(interval_seconds)
        raw_duration = float(duration_seconds)
        if not math.isfinite(raw_interval) or raw_interval <= 0:
            raise ValueError("interval_seconds must be finite and greater than zero.")
        if not math.isfinite(raw_duration) or raw_duration <= 0:
            raise ValueError("duration_seconds must be finite and greater than zero.")
        interval = min(max(raw_interval, 0.5), 60.0)
        duration = min(max(raw_duration, 0.5), MAX_MONITOR_DURATION_SECONDS)
        started = clock_fn()
        collected: list[MonitorSample] = []
        prev_net = None
        prev_time = started

        while True:
            if cancel_event is not None and cancel_event.is_set():
                break
            now = clock_fn()
            if collected and (now - started) >= duration:
                break

            cpu = collect_cpu(self.adapter, sample_interval=min(interval, 0.2))
            mem = collect_memory(self.adapter)
            gpu = self._cached_gpu()
            temp = collect_temperature(self.adapter)
            net = collect_network(self.adapter)

            rates = ()
            if prev_net is not None:
                dt = max(now - prev_time, 0.001)
                rates = compute_bandwidth_rates(prev_net, net, dt)
            prev_net = net
            prev_time = now

            gpu_util = max((g.utilization_percent for g in gpu.gpus if g.utilization_percent is not None), default=None)
            max_temp = max((s.temperature_celsius for s in temp.sensors), default=None)
            sample = MonitorSample(
                timestamp=utc_now_iso(),
                monotonic_seconds=round(now, 3),
                cpu_percent=cpu.utilization_percent,
                memory_percent=mem.utilization_percent,
                gpu_percent=gpu_util,
                max_temp_celsius=max_temp,
                network_rates=rates,
            )
            self.history.append(sample)
            collected.append(sample)
            if sample_cb:
                sample_cb(sample)

            if (clock_fn() - started) + interval > duration:
                break
            if cancel_event is not None and cancel_event.is_set():
                break
            sleep_fn(interval)

        return collected
