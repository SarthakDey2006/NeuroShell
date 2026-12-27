"""Process enumeration, filtering, and sorting (no command-line secret exposure)."""

from __future__ import annotations

from system_intelligence.models import ProcessInfo, ProcessListMetrics
from system_intelligence.platform_adapters.base import PlatformAdapter


def collect_processes(
    adapter: PlatformAdapter,
    *,
    sort_by: str = "memory",
    pid: int | None = None,
    name_filter: str | None = None,
    limit: int = 20,
) -> ProcessListMetrics:
    capped = max(1, min(limit, 200))
    raw = adapter.get_processes(limit=200)
    items: list[ProcessInfo] = list(raw.processes)
    if pid is not None:
        items = [p for p in items if p.pid == pid]
    if name_filter:
        folded = name_filter.casefold().strip()
        items = [p for p in items if folded in p.name.casefold()]
    if sort_by == "cpu":
        items.sort(key=lambda p: (-(p.cpu_percent if p.cpu_percent is not None else -1.0), -(p.memory_rss_bytes or 0), p.pid))
    else:
        items.sort(key=lambda p: (-(p.memory_rss_bytes or 0), p.pid))
    return ProcessListMetrics(
        processes=tuple(items[:capped]),
        total_count=raw.total_count,
        access_denied_count=raw.access_denied_count,
        status=raw.status,
        note=raw.note,
    )
