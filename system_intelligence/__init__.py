"""Phase 6: Read-only, cross-platform System Intelligence package."""

from system_intelligence.battery import collect_battery
from system_intelligence.collector import SystemCollector
from system_intelligence.cpu import collect_cpu
from system_intelligence.gpu import collect_gpu
from system_intelligence.health_analyzer import analyze_health
from system_intelligence.memory import collect_memory
from system_intelligence.models import (
    BatteryMetrics,
    BottleneckFinding,
    CPUMetrics,
    CapabilityStatus,
    CollectionIssue,
    GPUInfo,
    GPUMetrics,
    HealthWarning,
    MemoryMetrics,
    MonitorSample,
    NetworkBandwidthRate,
    NetworkInterface,
    NetworkMetrics,
    OSInfo,
    ProcessInfo,
    ProcessListMetrics,
    ServiceInfo,
    ServiceListMetrics,
    StorageMetrics,
    StoragePartition,
    SystemHealthReport,
    SystemSnapshot,
    TemperatureMetrics,
    TemperatureSensor,
    sanitize_os_text,
)
from system_intelligence.network import collect_network, compute_bandwidth_rates
from system_intelligence.platform_adapters import (
    LinuxAdapter,
    PlatformAdapter,
    UnsupportedPlatformAdapter,
    WindowsAdapter,
    get_platform_adapter,
)
from system_intelligence.processes import collect_processes
from system_intelligence.services import collect_services
from system_intelligence.storage import collect_storage
from system_intelligence.system_report import format_system_report, format_untrusted_system_context
from system_intelligence.temperature import collect_temperature

__all__ = [
    "BatteryMetrics",
    "BottleneckFinding",
    "CPUMetrics",
    "CapabilityStatus",
    "CollectionIssue",
    "GPUInfo",
    "GPUMetrics",
    "HealthWarning",
    "LinuxAdapter",
    "MemoryMetrics",
    "MonitorSample",
    "NetworkBandwidthRate",
    "NetworkInterface",
    "NetworkMetrics",
    "OSInfo",
    "PlatformAdapter",
    "ProcessInfo",
    "ProcessListMetrics",
    "ServiceInfo",
    "ServiceListMetrics",
    "StorageMetrics",
    "StoragePartition",
    "SystemCollector",
    "SystemHealthReport",
    "SystemSnapshot",
    "TemperatureMetrics",
    "TemperatureSensor",
    "UnsupportedPlatformAdapter",
    "WindowsAdapter",
    "analyze_health",
    "collect_battery",
    "collect_cpu",
    "collect_gpu",
    "collect_memory",
    "collect_network",
    "collect_processes",
    "collect_services",
    "collect_storage",
    "collect_temperature",
    "compute_bandwidth_rates",
    "format_system_report",
    "format_untrusted_system_context",
    "get_platform_adapter",
    "sanitize_os_text",
]
