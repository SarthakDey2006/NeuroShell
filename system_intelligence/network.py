"""Network interface collection and interval-based bandwidth calculation."""

from __future__ import annotations

from system_intelligence.models import NetworkBandwidthRate, NetworkMetrics
from system_intelligence.platform_adapters.base import PlatformAdapter


def collect_network(adapter: PlatformAdapter) -> NetworkMetrics:
    return adapter.get_network_metrics()


def compute_bandwidth_rates(
    previous: NetworkMetrics,
    current: NetworkMetrics,
    interval_seconds: float,
) -> tuple[NetworkBandwidthRate, ...]:
    """Compute rx/tx bytes/sec from time-separated cumulative counters, handling resets."""
    if interval_seconds <= 0:
        return ()
    prev_map = {iface.name: iface for iface in previous.interfaces}
    rates: list[NetworkBandwidthRate] = []
    for cur in current.interfaces:
        prev = prev_map.get(cur.name)
        if (
            prev is None
            or cur.bytes_received is None
            or cur.bytes_sent is None
            or prev.bytes_received is None
            or prev.bytes_sent is None
        ):
            continue
        d_rx = cur.bytes_received - prev.bytes_received
        d_tx = cur.bytes_sent - prev.bytes_sent
        reset = d_rx < 0 or d_tx < 0
        rx_rate = 0.0 if reset else round(d_rx / interval_seconds, 2)
        tx_rate = 0.0 if reset else round(d_tx / interval_seconds, 2)
        rates.append(
            NetworkBandwidthRate(
                interface=cur.name,
                interval_seconds=round(interval_seconds, 3),
                rx_bytes_per_sec=rx_rate,
                tx_bytes_per_sec=tx_rate,
                counter_reset=reset,
            )
        )
    return tuple(rates)
