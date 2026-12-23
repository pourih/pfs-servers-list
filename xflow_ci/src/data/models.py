"""Entity models for database records and domain representations."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class NodeRecord:
    """Canonical database record representing an Xray proxy node."""
    node_id: str
    raw_uri: str
    protocol: str
    server_address: str
    port: int
    seq_id: int | None = None
    exit_ip: str | None = None
    geo_country: str | None = None
    exit_city: str | None = None
    isp: str | None = None
    google_country: str | None = None
    is_google_bad: int = 0
    http_latency_ms: float | None = None
    last_speed_mbps: float | None = None
    effective_speed_mbps: float | None = None
    cumulative_score: int = 0
    current_tournament_rank: int | None = None
    consecutive_zero_runs: int = 0
    is_dead: int = 0
    first_seen_at: float = field(default_factory=time.time)
    last_tested_at: float = field(default_factory=time.time)

    @classmethod
    def from_row(cls, row: Any) -> NodeRecord:
        """Construct a NodeRecord instance from a sqlite3.Row or mapping."""
        keys = set(row.keys()) if hasattr(row, "keys") else set()
        return cls(
            node_id=row["node_id"],
            seq_id=row["seq_id"] if row["seq_id"] is not None else None,
            raw_uri=row["raw_uri"],
            protocol=row["protocol"],
            server_address=row["server_address"],
            port=int(row["port"]),
            exit_ip=row["exit_ip"] or None,
            geo_country=row["geo_country"] or None,
            exit_city=(row["exit_city"] or None) if "exit_city" in keys else None,
            isp=row["isp"] or None,
            google_country=row["google_country"] or None,
            is_google_bad=int(row["is_google_bad"] or 0),
            http_latency_ms=float(row["http_latency_ms"]) if row["http_latency_ms"] is not None else None,
            last_speed_mbps=float(row["last_speed_mbps"]) if row["last_speed_mbps"] is not None else None,
            effective_speed_mbps=float(row["effective_speed_mbps"]) if row["effective_speed_mbps"] is not None else None,
            cumulative_score=int(row["cumulative_score"] or 0),
            current_tournament_rank=int(row["current_tournament_rank"]) if row["current_tournament_rank"] is not None else None,
            consecutive_zero_runs=int(row["consecutive_zero_runs"] or 0),
            is_dead=int(row["is_dead"] or 0),
            first_seen_at=float(row["first_seen_at"]),
            last_tested_at=float(row["last_tested_at"]),
        )
