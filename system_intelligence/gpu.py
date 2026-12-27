"""GPU metric collection wrapper."""

from __future__ import annotations

from system_intelligence.models import GPUMetrics
from system_intelligence.platform_adapters.base import PlatformAdapter


def collect_gpu(adapter: PlatformAdapter) -> GPUMetrics:
    return adapter.get_gpu_metrics()
