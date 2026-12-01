"""Domain event models for XrayFlow lifecycle, testing, and batch stages."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Event:
    """Base event class containing creation timestamp."""
    timestamp: float = field(default_factory=time.time)


@dataclass
class NodeTested(Event):
    """Emitted after an individual node completes a probe."""
    node_id: str = ""
    success: bool = False
    latency_ms: float | None = None
    speed_mbps: float | None = None
    error: str | None = None
    protocol: str = ""
    endpoint: str = ""
    elapsed_ms: float | None = None


@dataclass
class BatchProgress(Event):
    """Emitted during batch execution across xray inbounds."""
    batch_index: int = 0
    total_batches: int = 0
    current_node: int = 0
    total_nodes: int = 0
    node_id: str = ""
    success: bool = False
    latency_ms: float | None = None
    protocol: str = ""
    endpoint: str = ""
    source_url: str = ""
    error: str | None = None
    pass_num: int = 1
    elapsed_ms: float | None = None


@dataclass
class RoundProgress(Event):
    """Emitted during multi-round elimination tournaments."""
    round_num: int = 1
    completed: int = 0
    total: int = 0
    node_id: str = ""
    speed_mbps: float | None = None
    passed: bool = False
    protocol: str = ""
    endpoint: str = ""
    threshold_mbps: float | None = None
    bytes_downloaded: int | None = None
    elapsed_ms: float | None = None
    partial_timeout: bool = False
    error: str | None = None
    strikes: int = 0
    is_dead: bool = False
    points_awarded: int = 0


@dataclass
class GeoProgress(Event):
    """Emitted during geo resolution of nodes."""
    completed: int = 0
    total: int = 0
    node_id: str = ""
    country_code: str = ""
    isp: str = ""
    is_blocked: bool = False
    cached: bool = False
    google_country: str = ""
    reason: str = ""
    exit_ip: str = ""
    pass_num: int = 1
    error: str | None = None
    elapsed_ms: float | None = None
    auto_blacklisted: bool = False
    rate_limited: bool = False


@dataclass
class StabilityProgress(Event):
    """Emitted during IP stability / rotating exit IP checks."""
    completed: int = 0
    total: int = 0
    node_id: str = ""
    is_rotating: bool = False
    ip1: str = ""
    ip2: str = ""
    unresolved: bool = False
    probes: int = 2
    interval_sec: float = 1.5
    reason: str = ""
    pass_num: int = 1
    elapsed_ms: float | None = None
    auto_blacklisted: bool = False


@dataclass
class GreyNoiseProgress(Event):
    """Emitted during GreyNoise IP reputation checks."""
    completed: int = 0
    total: int = 0
    node_id: str = ""
    ip: str = ""
    is_dirty: bool = False
    reason: str = ""
    cached: bool = False
    unverified: bool = False
    classification: str = ""
    noise: bool = False
    riot: bool = False
    trust_level: str = ""
    pass_num: int = 1
    error: str | None = None
    elapsed_ms: float | None = None
    auto_blacklisted: bool = False
    rate_limited: bool = False


@dataclass
class SubrankProgress(Event):
    """Emitted when an individual subscription source completes sampling and scoring."""
    completed: int = 0
    total: int = 0
    source_url: str = ""
    alive_count: int = 0
    sample_size: int = 0
    wilson_score: float = 0.0
    is_local: bool = False
    total_candidates: int = 0
    valid_sampled: int = 0
    elapsed_ms: float | None = None
    error: str | None = None


@dataclass
class IngestProgress(Event):
    """Emitted during node ingestion from database, local files, and remote subscriptions."""
    source: str = ""
    source_type: str = "file"
    completed: int = 0
    total: int = 0
    extracted_count: int = 0
    parsed_count: int = 0
    failed_parse_count: int = 0
    capped_from: int | None = None
    http_status: int | None = None
    elapsed_ms: float | None = None
    error: str | None = None


@dataclass
class DiagnosticProgress(Event):
    """Emitted during PhysicsDiagnosticStage multi-pass telemetry sweeps."""
    pass_num: int = 1
    total_passes: int = 1
    completed: int = 0
    total: int = 0
    node_id: str = ""
    protocol: str = ""
    endpoint: str = ""
    success: bool = False
    latency_ms: float | None = None
    speed_mbps: float | None = None
    effective_speed_mbps: float | None = None
    reliability_factor: float | None = None
    error: str | None = None


@dataclass
class ExportProgress(Event):
    """Emitted when ExportStage persists files, SQLite rows, or CSV reports."""
    target_file: str | None = None
    exported_count: int = 0
    sqlite_synced: int = 0
    sqlite_errors: int = 0
    csv_file: str | None = None
    csv_rows: int = 0


@dataclass
class StageStarted(Event):
    """Emitted when a pipeline workflow stage begins."""
    stage_name: str = ""
    total_items: int = 0
    stage_index: int = 0
    total_stages: int = 0
    stage_type: str = ""
    params: dict[str, Any] = field(default_factory=dict)


@dataclass
class StageFinished(Event):
    """Emitted when a pipeline workflow stage completes."""
    stage_name: str = ""
    passed_items: int = 0
    failed_items: int = 0
    elapsed_sec: float | None = None
    throughput_per_sec: float | None = None
    cached_items: int = 0


@dataclass
class FilterBreakdown(Event):
    """Emitted by FilterStage to report itemized drop metrics."""
    stage_name: str = "filter"
    total_in: int = 0
    retained: int = 0
    dropped: int = 0
    reasons: dict[str, int] = field(default_factory=dict)
    dedup_by: str | None = None
    sample_errors: list[str] = field(default_factory=list)


@dataclass
class StageDiagnostic(Event):
    """Structured diagnostic, pass transition, or batch/stage failure event."""
    stage_name: str = ""
    severity: str = "info"
    title: str = ""
    detail: str = ""
    error: str | None = None
    target: str = ""
    affected_count: int = 0
    elapsed_sec: float | None = None


@dataclass
class PipelineFailed(Event):
    """Emitted when an unhandled stage exception aborts workflow execution."""
    stage_name: str = ""
    stage_index: int = 0
    total_stages: int = 0
    error_type: str = ""
    error_message: str = ""
    elapsed_sec: float | None = None


@dataclass
class BinaryStatus(Event):
    """Emitted during Xray binary discovery or automated download."""
    status: str = ""
    binary_path: str = ""
    asset_name: str = ""
    source_url: str = ""
    error: str | None = None
