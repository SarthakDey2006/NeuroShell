"""Read-only service enumeration wrapper."""

from __future__ import annotations

from system_intelligence.models import ServiceListMetrics
from system_intelligence.platform_adapters.base import PlatformAdapter


def collect_services(adapter: PlatformAdapter, *, limit: int = 50) -> ServiceListMetrics:
    return adapter.get_services(limit=max(1, min(limit, 200)))
