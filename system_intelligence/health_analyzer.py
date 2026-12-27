"""Deterministic health warning and sustained bottleneck analysis."""

from __future__ import annotations

from typing import Sequence

from system_intelligence.models import (
    BottleneckFinding,
    CapabilityStatus,
    HealthWarning,
    MonitorSample,
    SystemHealthReport,
    SystemSnapshot,
)


CPU_WARN_PERCENT = 85.0
MEM_WARN_PERCENT = 85.0
MEM_CRIT_PERCENT = 95.0
SWAP_WARN_PERCENT = 60.0
STORAGE_WARN_PERCENT = 85.0
STORAGE_CRIT_PERCENT = 95.0
TEMP_WARN_CELSIUS = 85.0
TEMP_CRIT_CELSIUS = 95.0
GPU_WARN_PERCENT = 92.0
BATTERY_HEALTH_WARN_PERCENT = 70.0


def analyze_health(
    snapshot: SystemSnapshot,
    *,
    history: Sequence[MonitorSample] = (),
) -> SystemHealthReport:
    """Evaluate collected metrics deterministically without guessing missing sensors."""
    warnings: list[HealthWarning] = []
    bottlenecks: list[BottleneckFinding] = []
    sample_count = max(1, len(history))

    # --- CPU ---
    cpu_samples = [s.cpu_percent for s in history if s.cpu_percent is not None]
    if len(cpu_samples) >= 3:
        sustained_high = all(v >= CPU_WARN_PERCENT for v in cpu_samples[-3:])
        avg_cpu = sum(cpu_samples[-3:]) / 3.0
        if sustained_high:
            warnings.append(
                HealthWarning(
                    metric="cpu.utilization_percent",
                    severity="warning",
                    observed_value=f"{avg_cpu:.1f}% (3 consecutive samples)",
                    threshold=f">= {CPU_WARN_PERCENT:.0f}% sustained",
                    explanation="Sustained high CPU utilization can slow responsiveness and increase power/thermal load.",
                    unavailable_context="Per-process CPU% may not be exposed on all platforms without admin/interval sampling.",
                    confirmed=True,
                )
            )
            top_proc = snapshot.processes.processes[0].name if snapshot.processes.processes else "unknown"
            bottlenecks.append(
                BottleneckFinding(
                    category="cpu",
                    observed_condition=f"Sustained CPU usage averaging {avg_cpu:.1f}%",
                    potential_cause=f"Compute-intensive workload (inspect top process, e.g., {top_proc})",
                    supporting_evidence=f"Last 3 samples: {', '.join(f'{v:.1f}%' for v in cpu_samples[-3:])}",
                    confidence="high",
                    suggested_investigation="Run `system processes --sort cpu` or `--sort memory` and review active tasks.",
                )
            )
        elif snapshot.cpu.utilization_percent is not None and snapshot.cpu.utilization_percent >= CPU_WARN_PERCENT:
            warnings.append(
                HealthWarning(
                    metric="cpu.utilization_percent",
                    severity="info",
                    observed_value=f"{snapshot.cpu.utilization_percent:.1f}% (single spike)",
                    threshold=f">= {CPU_WARN_PERCENT:.0f}%",
                    explanation="A brief CPU spike was observed, but recent history does not confirm a sustained bottleneck.",
                    confirmed=False,
                )
            )
    elif snapshot.cpu.utilization_percent is not None and snapshot.cpu.utilization_percent >= CPU_WARN_PERCENT:
        warnings.append(
            HealthWarning(
                metric="cpu.utilization_percent",
                severity="warning",
                observed_value=f"{snapshot.cpu.utilization_percent:.1f}% (single sample)",
                threshold=f">= {CPU_WARN_PERCENT:.0f}%",
                explanation="High CPU usage observed on a single reading; run `system monitor` to check whether it persists.",
                unavailable_context="Multi-sample history unavailable.",
                confirmed=False,
            )
        )

    # --- Memory ---
    mem = snapshot.memory
    if mem.status is CapabilityStatus.SUPPORTED and mem.utilization_percent is not None:
        if mem.utilization_percent >= MEM_CRIT_PERCENT:
            sev, conf = "critical", "high"
        elif mem.utilization_percent >= MEM_WARN_PERCENT:
            sev, conf = "warning", "medium"
        else:
            sev, conf = "", ""
        if sev:
            top_mem = snapshot.processes.processes[0] if snapshot.processes.processes else None
            top_note = f"{top_mem.name} ({(top_mem.memory_rss_bytes or 0) // (1024 * 1024)} MiB)" if top_mem else "unavailable"
            warnings.append(
                HealthWarning(
                    metric="memory.utilization_percent",
                    severity=sev,
                    observed_value=f"{mem.utilization_percent:.1f}%",
                    threshold=f">= {MEM_CRIT_PERCENT if sev == 'critical' else MEM_WARN_PERCENT:.0f}%",
                    explanation="Low available RAM can trigger heavy paging/swapping and slow applications.",
                    unavailable_context="",
                    confirmed=sev == "critical",
                )
            )
            bottlenecks.append(
                BottleneckFinding(
                    category="memory",
                    observed_condition=f"RAM utilization at {mem.utilization_percent:.1f}%",
                    potential_cause="Memory-intensive applications or caches",
                    supporting_evidence=f"Top RSS process: {top_note}",
                    confidence=conf,
                    suggested_investigation="Run `system processes --sort memory` to review top consumers.",
                )
            )
    if mem.swap_utilization_percent is not None and mem.swap_utilization_percent >= SWAP_WARN_PERCENT:
        warnings.append(
            HealthWarning(
                metric="memory.swap_utilization_percent",
                severity="warning",
                observed_value=f"{mem.swap_utilization_percent:.1f}%",
                threshold=f">= {SWAP_WARN_PERCENT:.0f}%",
                explanation="Elevated swap/page-file usage often indicates memory pressure.",
                confirmed=False,
            )
        )

    # --- Storage ---
    for part in snapshot.storage.partitions:
        if part.utilization_percent >= STORAGE_CRIT_PERCENT:
            warnings.append(
                HealthWarning(
                    metric=f"storage.{part.mount_point}",
                    severity="critical",
                    observed_value=f"{part.utilization_percent:.1f}% full",
                    threshold=f">= {STORAGE_CRIT_PERCENT:.0f}%",
                    explanation="Critically low disk space can prevent updates, builds, and safe file writes.",
                    confirmed=True,
                )
            )
            bottlenecks.append(
                BottleneckFinding(
                    category="storage",
                    observed_condition=f"Partition {part.mount_point} is {part.utilization_percent:.1f}% full",
                    potential_cause="Large files, caches, or accumulated build artifacts",
                    supporting_evidence=f"Free space: {part.free_bytes // (1024 * 1024)} MiB of {part.total_bytes // (1024 * 1024)} MiB",
                    confidence="high",
                    suggested_investigation="Run `scan disk` on a targeted folder (read-only) to inspect largest files.",
                )
            )
        elif part.utilization_percent >= STORAGE_WARN_PERCENT:
            warnings.append(
                HealthWarning(
                    metric=f"storage.{part.mount_point}",
                    severity="warning",
                    observed_value=f"{part.utilization_percent:.1f}% full",
                    threshold=f">= {STORAGE_WARN_PERCENT:.0f}%",
                    explanation="Low free disk space can degrade filesystem performance over time.",
                    confirmed=True,
                )
            )

    # --- Temperature ---
    for sensor in snapshot.temperature.sensors:
        crit = sensor.critical_celsius or TEMP_CRIT_CELSIUS
        if sensor.temperature_celsius >= crit:
            warnings.append(
                HealthWarning(
                    metric=f"temperature.{sensor.name}",
                    severity="critical",
                    observed_value=f"{sensor.temperature_celsius:.1f} C",
                    threshold=f">= {crit:.0f} C",
                    explanation="High reported temperature may trigger thermal throttling; single readings do not confirm hardware failure.",
                    confirmed=False,
                )
            )
            bottlenecks.append(
                BottleneckFinding(
                    category="thermal",
                    observed_condition=f"Sensor {sensor.name} at {sensor.temperature_celsius:.1f} C",
                    potential_cause="Sustained load, restricted airflow, or dust buildup",
                    supporting_evidence=f"Source: {sensor.source}",
                    confidence="medium",
                    suggested_investigation="Verify airflow/cooling and re-sample with `system monitor`.",
                )
            )
        elif sensor.temperature_celsius >= TEMP_WARN_CELSIUS:
            warnings.append(
                HealthWarning(
                    metric=f"temperature.{sensor.name}",
                    severity="warning",
                    observed_value=f"{sensor.temperature_celsius:.1f} C",
                    threshold=f">= {TEMP_WARN_CELSIUS:.0f} C",
                    explanation="Elevated temperature reading; monitor under load.",
                    confirmed=False,
                )
            )

    # --- GPU ---
    for gpu in snapshot.gpu.gpus:
        if gpu.utilization_percent is not None and gpu.utilization_percent >= GPU_WARN_PERCENT:
            bottlenecks.append(
                BottleneckFinding(
                    category="gpu",
                    observed_condition=f"GPU {gpu.model} at {gpu.utilization_percent:.1f}% utilization",
                    potential_cause="Graphics, ML, or compute workload saturating GPU",
                    supporting_evidence=f"Source: {gpu.source}",
                    confidence="medium",
                    suggested_investigation="Monitor GPU utilization over time with `system monitor`.",
                )
            )

    # --- Battery ---
    if snapshot.battery.health_percent is not None and snapshot.battery.health_percent < BATTERY_HEALTH_WARN_PERCENT:
        warnings.append(
            HealthWarning(
                metric="battery.health_percent",
                severity="warning",
                observed_value=f"{snapshot.battery.health_percent:.1f}%",
                threshold=f"< {BATTERY_HEALTH_WARN_PERCENT:.0f}%",
                explanation="Reduced full-charge capacity indicates battery wear over time.",
                confirmed=False,
            )
        )

    # --- Network ---
    for iface in snapshot.network.interfaces:
        errs = (iface.errors_in or 0) + (iface.errors_out or 0)
        if errs > 0:
            warnings.append(
                HealthWarning(
                    metric=f"network.{iface.name}.errors",
                    severity="warning",
                    observed_value=f"{errs} cumulative error(s)",
                    threshold="> 0 cumulative errors",
                    explanation="Cumulative interface errors were recorded; compare deltas over time before concluding an active fault.",
                    confirmed=False,
                )
            )

    # Determine overall status honestly.
    has_any_core_metric = (
        snapshot.memory.utilization_percent is not None
        or snapshot.cpu.utilization_percent is not None
        or bool(snapshot.storage.partitions)
    )
    if any(w.severity == "critical" for w in warnings):
        overall = "critical"
    elif any(w.severity == "warning" for w in warnings):
        overall = "warning"
    elif not has_any_core_metric:
        overall = "indeterminate"
    else:
        overall = "healthy"

    return SystemHealthReport(
        overall_status=overall,
        warnings=tuple(warnings),
        bottlenecks=tuple(bottlenecks),
        sample_count=sample_count,
    )
