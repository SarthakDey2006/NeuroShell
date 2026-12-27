"""Battery metric collection wrapper."""

from __future__ import annotations

from system_intelligence.models import BatteryMetrics
from system_intelligence.platform_adapters.base import PlatformAdapter


def collect_battery(adapter: PlatformAdapter) -> BatteryMetrics:
    return adapter.get_battery_metrics()
