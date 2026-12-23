"""Pipeline execution context and node candidate representation."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.core.config import AppConfig
from src.data.db import Database
from src.data.models import NodeRecord
from src.events.bus import EventBus
from src.parser.uri_parser import ParsedNode


@dataclass
class NodeCandidate:
    """Working in-memory candidate representation passed across pipeline stages."""
    node: ParsedNode
    seq_id: int | None = None
    source_url: str = "local"
    latency_ms: float | None = None
    speed_mbps: float | None = None
    effective_speed_mbps: float | None = None
    reliability_factor: float = 1.0
    exit_ip: str | None = None
    country_code: str | None = None
    exit_city: str | None = None
    isp: str | None = None
    google_country: str | None = None
    is_google_bad: bool = False
    hygiene_warnings: tuple[str, ...] = ()
    cumulative_score: int = 0
    tournament_rank: int | None = None
    consecutive_zero_runs: int = 0
    is_dead: bool = False
    error: str | None = None
    probe_runs: list[dict[str, Any]] = field(default_factory=list)

    @property
    def node_id(self) -> str:
        """Convenience property mapping to the node's unique ID."""
        return self.node.node_id

    def to_node_record(self) -> NodeRecord:
        """Convert in-memory candidate into a database persistence entity."""
        return NodeRecord(
            node_id=self.node.node_id,
            seq_id=self.seq_id,
            raw_uri=self.node.raw_uri,
            protocol=self.node.protocol,
            server_address=self.node.address,
            port=self.node.port,
            exit_ip=self.exit_ip,
            geo_country=self.country_code,
            exit_city=self.exit_city,
            isp=self.isp,
            google_country=self.google_country,
            is_google_bad=1 if self.is_google_bad else 0,
            http_latency_ms=self.latency_ms,
            last_speed_mbps=self.speed_mbps,
            effective_speed_mbps=self.effective_speed_mbps,
            cumulative_score=self.cumulative_score,
            current_tournament_rank=self.tournament_rank,
            consecutive_zero_runs=self.consecutive_zero_runs,
            is_dead=1 if self.is_dead else 0,
            first_seen_at=time.time(),
            last_tested_at=time.time(),
        )

    @classmethod
    def from_node_record(cls, record: NodeRecord, parsed: ParsedNode) -> NodeCandidate:
        """Reconstruct a NodeCandidate from a stored NodeRecord and parsed URI."""
        return cls(
            node=parsed,
            seq_id=record.seq_id,
            latency_ms=record.http_latency_ms,
            speed_mbps=record.last_speed_mbps,
            effective_speed_mbps=record.effective_speed_mbps,
            exit_ip=record.exit_ip,
            country_code=record.geo_country,
            exit_city=record.exit_city,
            isp=record.isp,
            google_country=record.google_country,
            is_google_bad=bool(record.is_google_bad),
            cumulative_score=record.cumulative_score,
            tournament_rank=record.current_tournament_rank,
            consecutive_zero_runs=record.consecutive_zero_runs,
            is_dead=bool(record.is_dead),
        )


@dataclass
class PipelineContext:
    """Stateful context object threaded sequentially through all workflow stages."""
    config: AppConfig
    db: Database
    event_bus: EventBus
    xray_binary: Path
    workflow_name: str = "default"
    candidates: list[NodeCandidate] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    source_scores: dict[str, float] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
