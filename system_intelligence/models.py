"""Typed, unit-explicit data models for Phase 6 read-only system intelligence."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from agent.project_analyzer import redact_secrets


class CapabilityStatus(str, Enum):
    SUPPORTED = "supported"
    UNSUPPORTED = "unsupported"
    UNAVAILABLE = "unavailable"
    PERMISSION_DENIED = "permission_denied"
    ERROR = "error"


_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sanitize_os_text(value: str, max_chars: int = 200) -> str:
    """Strip control characters, redact secret-like tokens, and bound untrusted OS strings."""
    cleaned = _CONTROL_RE.sub("", str(value or "")).strip()
    redacted, _ = redact_secrets(cleaned)
    if len(redacted) > max_chars:
        return redacted[:max_chars] + "..."
    return redacted


@dataclass(frozen=True)
class CollectionIssue:
    subsystem: str
    status: CapabilityStatus
    message: str


@dataclass(frozen=True)
class OSInfo:
    os_name: str
    os_release: str
    os_version: str
    architecture: str
    machine: str
    hostname_redacted: str = "[LOCAL_HOST]"
    python_version: str = ""
    uptime_seconds: float | None = None
    status: CapabilityStatus = CapabilityStatus.SUPPORTED


@dataclass(frozen=True)
class CPUMetrics:
    model: str | None = None
    logical_count: int | None = None
    physical_count: int | None = None
    utilization_percent: float | None = None
    per_core_percent: tuple[float, ...] = ()
    frequency_mhz: float | None = None
    load_average_1m: float | None = None
    load_average_5m: float | None = None
    load_average_15m: float | None = None
    temperature_celsius: float | None = None
    source: str = ""
    status: CapabilityStatus = CapabilityStatus.SUPPORTED
    note: str = ""


@dataclass(frozen=True)
class MemoryMetrics:
    total_bytes: int | None = None
    available_bytes: int | None = None
    used_bytes: int | None = None
    utilization_percent: float | None = None
    swap_total_bytes: int | None = None
    swap_used_bytes: int | None = None
    swap_utilization_percent: float | None = None
    pressure_indicator: str | None = None
    source: str = ""
    status: CapabilityStatus = CapabilityStatus.SUPPORTED
    note: str = ""


@dataclass(frozen=True)
class GPUInfo:
    vendor: str
    model: str
    utilization_percent: float | None = None
    dedicated_memory_total_bytes: int | None = None
    dedicated_memory_used_bytes: int | None = None
    shared_memory_total_bytes: int | None = None
    temperature_celsius: float | None = None
    power_watts: float | None = None
    fan_speed_rpm: int | None = None
    source: str = ""


@dataclass(frozen=True)
class GPUMetrics:
    gpus: tuple[GPUInfo, ...] = ()
    status: CapabilityStatus = CapabilityStatus.UNSUPPORTED
    note: str = ""


@dataclass(frozen=True)
class TemperatureSensor:
    name: str
    temperature_celsius: float
    category: str = "other"  # cpu | gpu | storage | other
    source: str = ""
    critical_celsius: float | None = None


@dataclass(frozen=True)
class TemperatureMetrics:
    sensors: tuple[TemperatureSensor, ...] = ()
    status: CapabilityStatus = CapabilityStatus.UNSUPPORTED
    note: str = ""


@dataclass(frozen=True)
class BatteryMetrics:
    battery_present: bool = False
    ac_connected: bool | None = None
    percent: float | None = None
    charging_state: str = "unknown"  # charging | discharging | full | idle | unknown | not_present
    estimated_remaining_seconds: int | None = None
    health_percent: float | None = None
    source: str = ""
    status: CapabilityStatus = CapabilityStatus.UNSUPPORTED
    note: str = ""


@dataclass(frozen=True)
class StoragePartition:
    device: str
    mount_point: str
    filesystem_type: str
    total_bytes: int
    used_bytes: int
    free_bytes: int
    utilization_percent: float
    read_bytes: int | None = None
    write_bytes: int | None = None


@dataclass(frozen=True)
class StorageMetrics:
    partitions: tuple[StoragePartition, ...] = ()
    status: CapabilityStatus = CapabilityStatus.SUPPORTED
    note: str = ""


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    name: str
    executable_path: str | None = None
    cpu_percent: float | None = None
    memory_rss_bytes: int | None = None
    user_label: str | None = None  # minimized/redacted when sensitive
    start_time_epoch: float | None = None
    thread_count: int | None = None
    parent_pid: int | None = None
    status: str = "unknown"


@dataclass(frozen=True)
class ProcessListMetrics:
    processes: tuple[ProcessInfo, ...] = ()
    total_count: int = 0
    access_denied_count: int = 0
    status: CapabilityStatus = CapabilityStatus.SUPPORTED
    note: str = ""


@dataclass(frozen=True)
class ServiceInfo:
    name: str
    display_name: str
    state: str  # running | stopped | paused | active | inactive | failed | unknown
    startup_type: str | None = None
    description: str | None = None


@dataclass(frozen=True)
class ServiceListMetrics:
    services: tuple[ServiceInfo, ...] = ()
    manager: str = ""  # windows_scm | systemd | none
    status: CapabilityStatus = CapabilityStatus.UNSUPPORTED
    note: str = ""


@dataclass(frozen=True)
class NetworkInterface:
    name: str
    is_up: bool | None = None
    ipv4_addresses: tuple[str, ...] = ()
    ipv6_addresses: tuple[str, ...] = ()
    mac_address: str | None = None
    bytes_received: int | None = None
    bytes_sent: int | None = None
    packets_received: int | None = None
    packets_sent: int | None = None
    errors_in: int | None = None
    errors_out: int | None = None
    drops_in: int | None = None
    drops_out: int | None = None


@dataclass(frozen=True)
class NetworkBandwidthRate:
    interface: str
    interval_seconds: float
    rx_bytes_per_sec: float
    tx_bytes_per_sec: float
    counter_reset: bool = False


@dataclass(frozen=True)
class NetworkMetrics:
    interfaces: tuple[NetworkInterface, ...] = ()
    active_connection_count: int | None = None
    status: CapabilityStatus = CapabilityStatus.SUPPORTED
    note: str = ""


@dataclass(frozen=True)
class HealthWarning:
    metric: str
    severity: str  # info | warning | critical
    observed_value: str
    threshold: str
    explanation: str
    unavailable_context: str = ""
    confirmed: bool = False


@dataclass(frozen=True)
class BottleneckFinding:
    category: str  # cpu | memory | storage | thermal | gpu | network
    observed_condition: str
    potential_cause: str
    supporting_evidence: str
    confidence: str  # low | medium | high
    suggested_investigation: str


@dataclass(frozen=True)
class SystemHealthReport:
    overall_status: str  # healthy | warning | critical | indeterminate
    warnings: tuple[HealthWarning, ...] = ()
    bottlenecks: tuple[BottleneckFinding, ...] = ()
    sample_count: int = 1
    disclaimer: str = (
        "Deterministic threshold-based assessment only. Single readings cannot confirm hardware failure."
    )


@dataclass(frozen=True)
class MonitorSample:
    timestamp: str
    monotonic_seconds: float
    cpu_percent: float | None
    memory_percent: float | None
    gpu_percent: float | None
    max_temp_celsius: float | None
    network_rates: tuple[NetworkBandwidthRate, ...] = ()


@dataclass(frozen=True)
class SystemSnapshot:
    collected_at: str
    os_info: OSInfo
    cpu: CPUMetrics
    memory: MemoryMetrics
    gpu: GPUMetrics
    temperature: TemperatureMetrics
    battery: BatteryMetrics
    storage: StorageMetrics
    processes: ProcessListMetrics
    services: ServiceListMetrics
    network: NetworkMetrics
    issues: tuple[CollectionIssue, ...] = ()
    unsupported: tuple[str, ...] = ()
