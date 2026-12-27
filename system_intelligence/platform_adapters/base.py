"""Platform adapter protocol and honest fallback adapter for unsupported OSes."""

from __future__ import annotations

import platform
import sys
from typing import Protocol

from system_intelligence.models import (
    BatteryMetrics,
    CPUMetrics,
    CapabilityStatus,
    GPUMetrics,
    MemoryMetrics,
    NetworkMetrics,
    OSInfo,
    ProcessListMetrics,
    ServiceListMetrics,
    StorageMetrics,
    TemperatureMetrics,
)


class PlatformAdapter(Protocol):
    platform_name: str

    def get_os_info(self) -> OSInfo: ...
    def get_cpu_metrics(self, *, sample_interval: float = 0.0) -> CPUMetrics: ...
    def get_memory_metrics(self) -> MemoryMetrics: ...
    def get_gpu_metrics(self) -> GPUMetrics: ...
    def get_temperature_metrics(self) -> TemperatureMetrics: ...
    def get_battery_metrics(self) -> BatteryMetrics: ...
    def get_storage_metrics(self) -> StorageMetrics: ...
    def get_processes(self, *, limit: int = 50) -> ProcessListMetrics: ...
    def get_services(self, *, limit: int = 50) -> ServiceListMetrics: ...
    def get_network_metrics(self) -> NetworkMetrics: ...


class UnsupportedPlatformAdapter:
    """Safe read-only adapter for operating systems without a dedicated implementation."""

    def __init__(self, platform_name: str | None = None) -> None:
        self.platform_name = platform_name or platform.system() or "unknown"

    def get_os_info(self) -> OSInfo:
        return OSInfo(
            os_name=self.platform_name,
            os_release=platform.release(),
            os_version=platform.version(),
            architecture=platform.architecture()[0],
            machine=platform.machine(),
            python_version=sys.version.split()[0],
            status=CapabilityStatus.UNSUPPORTED,
        )

    def get_cpu_metrics(self, *, sample_interval: float = 0.0) -> CPUMetrics:
        return CPUMetrics(status=CapabilityStatus.UNSUPPORTED, note=f"CPU adapter not implemented for {self.platform_name}.")

    def get_memory_metrics(self) -> MemoryMetrics:
        return MemoryMetrics(status=CapabilityStatus.UNSUPPORTED, note=f"Memory adapter not implemented for {self.platform_name}.")

    def get_gpu_metrics(self) -> GPUMetrics:
        return GPUMetrics(status=CapabilityStatus.UNSUPPORTED, note=f"GPU monitoring not implemented for {self.platform_name}.")

    def get_temperature_metrics(self) -> TemperatureMetrics:
        return TemperatureMetrics(status=CapabilityStatus.UNSUPPORTED, note=f"Temperature sensors not implemented for {self.platform_name}.")

    def get_battery_metrics(self) -> BatteryMetrics:
        return BatteryMetrics(status=CapabilityStatus.UNSUPPORTED, note=f"Battery monitoring not implemented for {self.platform_name}.")

    def get_storage_metrics(self) -> StorageMetrics:
        return StorageMetrics(status=CapabilityStatus.UNSUPPORTED, note=f"Storage adapter not implemented for {self.platform_name}.")

    def get_processes(self, *, limit: int = 50) -> ProcessListMetrics:
        return ProcessListMetrics(status=CapabilityStatus.UNSUPPORTED, note=f"Process monitoring not implemented for {self.platform_name}.")

    def get_services(self, *, limit: int = 50) -> ServiceListMetrics:
        return ServiceListMetrics(manager="none", status=CapabilityStatus.UNSUPPORTED, note=f"Service monitoring not implemented for {self.platform_name}.")

    def get_network_metrics(self) -> NetworkMetrics:
        return NetworkMetrics(status=CapabilityStatus.UNSUPPORTED, note=f"Network monitoring not implemented for {self.platform_name}.")
