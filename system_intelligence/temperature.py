"""Temperature sensor collection wrapper."""

from __future__ import annotations

from system_intelligence.models import TemperatureMetrics
from system_intelligence.platform_adapters.base import PlatformAdapter


def collect_temperature(adapter: PlatformAdapter) -> TemperatureMetrics:
    return adapter.get_temperature_metrics()
