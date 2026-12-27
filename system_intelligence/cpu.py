"""CPU metric collection wrapper."""

from __future__ import annotations

from system_intelligence.models import CPUMetrics
from system_intelligence.platform_adapters.base import PlatformAdapter


def collect_cpu(adapter: PlatformAdapter, *, sample_interval: float = 0.0) -> CPUMetrics:
    return adapter.get_cpu_metrics(sample_interval=sample_interval)
