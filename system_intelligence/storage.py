"""Storage metric collection wrapper (non-recursive partition statistics)."""

from __future__ import annotations

from system_intelligence.models import StorageMetrics
from system_intelligence.platform_adapters.base import PlatformAdapter


def collect_storage(adapter: PlatformAdapter) -> StorageMetrics:
    return adapter.get_storage_metrics()
