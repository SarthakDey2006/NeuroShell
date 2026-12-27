"""Memory metric collection wrapper."""

from __future__ import annotations

from system_intelligence.models import MemoryMetrics
from system_intelligence.platform_adapters.base import PlatformAdapter


def collect_memory(adapter: PlatformAdapter) -> MemoryMetrics:
    return adapter.get_memory_metrics()
