"""SQLite database repository for node intelligence, geo caching, and scoring."""
from __future__ import annotations

import contextlib
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Generator

from src.data.models import NodeRecord


class Database:
    """Thread-safe SQLite database manager for XrayFlow."""

    def __init__(self, db_path: str | Path = "data/xrayflow.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row

        # Optimize for concurrency and durability
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")

        self._init_tables()

    @contextlib.contextmanager
    def _get_connection(self) -> Generator[sqlite3.Connection, None, None]:
        """Context manager guaranteeing synchronized access and transaction commits."""
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def close(self) -> None:
        """Checkpoint WAL and close the underlying SQLite database connection."""
        with self._lock:
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            except Exception:
                pass
            try:
                self._conn.close()
            except Exception:
                pass

    def __enter__(self) -> Database:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _init_tables(self) -> None:
        """Initialize all relational database tables and indexes."""
        with self._get_connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS nodes (
                    node_id TEXT PRIMARY KEY,
                    seq_id INTEGER UNIQUE,
                    raw_uri TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    server_address TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    exit_ip TEXT,
                    geo_country TEXT,
                    isp TEXT,
                    google_country TEXT,
                    is_google_bad INTEGER DEFAULT 0,
                    http_latency_ms REAL,
                    last_speed_mbps REAL,
                    effective_speed_mbps REAL,
                    cumulative_score INTEGER DEFAULT 0,
                    current_tournament_rank INTEGER,
                    consecutive_zero_runs INTEGER DEFAULT 0,
                    is_dead INTEGER DEFAULT 0,
                    first_seen_at REAL NOT NULL,
                    last_tested_at REAL NOT NULL
                );

                CREATE UNIQUE INDEX IF NOT EXISTS idx_nodes_seq_id ON nodes(seq_id);
                CREATE INDEX IF NOT EXISTS idx_nodes_is_dead ON nodes(is_dead);
                CREATE INDEX IF NOT EXISTS idx_nodes_cumulative_score ON nodes(cumulative_score);

                CREATE TABLE IF NOT EXISTS geo_cache (
                    ip TEXT PRIMARY KEY,
                    country_code TEXT,
                    isp TEXT,
                    google_country TEXT,
                    is_google_bad INTEGER DEFAULT 0,
                    updated_at REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_geo_updated ON geo_cache(updated_at);

                CREATE TABLE IF NOT EXISTS greynoise_cache (
                    ip TEXT PRIMARY KEY,
                    status TEXT,
                    classification TEXT,
                    noise INTEGER DEFAULT 0,
                    common_business_services INTEGER DEFAULT 0,
                    trust_level TEXT,
                    is_dirty INTEGER DEFAULT 0,
                    dirty_reason TEXT,
                    updated_at REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_greynoise_updated ON greynoise_cache(updated_at);

                CREATE TABLE IF NOT EXISTS scores_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    node_id TEXT NOT NULL,
                    points_awarded INTEGER NOT NULL,
                    reason TEXT,
                    timestamp REAL NOT NULL,
                    FOREIGN KEY(node_id) REFERENCES nodes(node_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_scores_node_id ON scores_history(node_id);

                CREATE TABLE IF NOT EXISTS subrank_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_url TEXT NOT NULL,
                    network TEXT NOT NULL,
                    samples_tested INTEGER NOT NULL,
                    samples_alive INTEGER NOT NULL,
                    wilson_score REAL NOT NULL,
                    timestamp REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_subrank_source ON subrank_history(source_url, network);
                """
            )

    # -------------------------------------------------------------------------
    # Node Operations
    # -------------------------------------------------------------------------

    def upsert_node(self, node: NodeRecord) -> int:
        """
        Upsert a node record. Assigns a persistent monotonic seq_id for new nodes.
        Returns the node's assigned seq_id.
        """
        now = time.time()
        first_seen = node.first_seen_at if node.first_seen_at > 0 else now
        last_tested = node.last_tested_at if node.last_tested_at > 0 else now

        with self._get_connection() as conn:
            # Query existing seq_id if present
            cur = conn.execute("SELECT seq_id FROM nodes WHERE node_id = ?", (node.node_id,))
            existing_row = cur.fetchone()

            if existing_row and existing_row["seq_id"] is not None:
                assigned_seq_id = existing_row["seq_id"]
            elif node.seq_id is not None and node.seq_id > 0:
                assigned_seq_id = node.seq_id
            else:
                max_cur = conn.execute("SELECT COALESCE(MAX(seq_id), 0) + 1 AS next_seq FROM nodes")
                assigned_seq_id = int(max_cur.fetchone()["next_seq"])

            conn.execute(
                """
                INSERT INTO nodes (
                    node_id, seq_id, raw_uri, protocol, server_address, port,
                    exit_ip, geo_country, isp, google_country, is_google_bad,
                    http_latency_ms, last_speed_mbps, effective_speed_mbps,
                    cumulative_score, current_tournament_rank, consecutive_zero_runs,
                    is_dead, first_seen_at, last_tested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    raw_uri = excluded.raw_uri,
                    protocol = CASE WHEN excluded.protocol != '' THEN excluded.protocol ELSE nodes.protocol END,
                    server_address = CASE WHEN excluded.server_address != '' THEN excluded.server_address ELSE nodes.server_address END,
                    port = CASE WHEN excluded.port > 0 THEN excluded.port ELSE nodes.port END,
                    exit_ip = CASE WHEN excluded.exit_ip IS NOT NULL AND excluded.exit_ip != '' THEN excluded.exit_ip ELSE nodes.exit_ip END,
                    geo_country = CASE WHEN excluded.geo_country IS NOT NULL AND excluded.geo_country != '' AND excluded.geo_country != 'XX' THEN excluded.geo_country ELSE nodes.geo_country END,
                    isp = CASE WHEN excluded.isp IS NOT NULL AND excluded.isp != '' AND excluded.isp != 'Unknown' THEN excluded.isp ELSE nodes.isp END,
                    google_country = CASE WHEN excluded.google_country IS NOT NULL AND excluded.google_country != '' THEN excluded.google_country ELSE nodes.google_country END,
                    is_google_bad = CASE WHEN excluded.is_google_bad != 0 THEN excluded.is_google_bad ELSE nodes.is_google_bad END,
                    http_latency_ms = COALESCE(excluded.http_latency_ms, nodes.http_latency_ms),
                    last_speed_mbps = COALESCE(excluded.last_speed_mbps, nodes.last_speed_mbps),
                    effective_speed_mbps = COALESCE(excluded.effective_speed_mbps, nodes.effective_speed_mbps),
                    cumulative_score = CASE WHEN excluded.cumulative_score > 0 THEN excluded.cumulative_score ELSE nodes.cumulative_score END,
                    current_tournament_rank = COALESCE(excluded.current_tournament_rank, nodes.current_tournament_rank),
                    last_tested_at = excluded.last_tested_at;
                """,
                (
                    node.node_id,
                    assigned_seq_id,
                    node.raw_uri,
                    node.protocol,
                    node.server_address,
                    node.port,
                    node.exit_ip,
                    node.geo_country,
                    node.isp,
                    node.google_country,
                    node.is_google_bad,
                    node.http_latency_ms,
                    node.last_speed_mbps,
                    node.effective_speed_mbps,
                    node.cumulative_score,
                    node.current_tournament_rank,
                    node.consecutive_zero_runs,
                    node.is_dead,
                    first_seen,
                    last_tested,
                ),
            )
            return assigned_seq_id

    def get_node(self, node_id: str) -> NodeRecord | None:
        """Retrieve a single node record by its node_id."""
        with self._get_connection() as conn:
            cur = conn.execute("SELECT * FROM nodes WHERE node_id = ?", (node_id,))
            row = cur.fetchone()
            return NodeRecord.from_row(row) if row else None

    def get_active_nodes(self, limit: int | None = None) -> list[NodeRecord]:
        """Retrieve all active (alive) nodes where is_dead == 0."""
        query = "SELECT * FROM nodes WHERE is_dead = 0 ORDER BY seq_id ASC"
        params: tuple[Any, ...] = ()
        if limit is not None and limit > 0:
            query += " LIMIT ?"
            params = (limit,)

        with self._get_connection() as conn:
            cur = conn.execute(query, params)
            return [NodeRecord.from_row(row) for row in cur.fetchall()]

    def update_test_metrics(
        self,
        node_id: str,
        latency_ms: float | None,
        speed_mbps: float | None,
    ) -> None:
        """Update test metrics for a node."""
        now = time.time()
        with self._get_connection() as conn:
            conn.execute(
                """
                UPDATE nodes
                SET http_latency_ms = ?,
                    last_speed_mbps = ?,
                    last_tested_at = ?
                WHERE node_id = ?;
                """,
                (latency_ms, speed_mbps, now, node_id),
            )

    def increment_node_score(
        self,
        node_id: str,
        points: int = 1,
        reason: str = "tournament",
    ) -> None:
        """Award cumulative score points and log the event in scores_history."""
        now = time.time()
        with self._get_connection() as conn:
            conn.execute(
                "UPDATE nodes SET cumulative_score = cumulative_score + ? WHERE node_id = ?",
                (points, node_id),
            )
            conn.execute(
                """
                INSERT INTO scores_history (node_id, points_awarded, reason, timestamp)
                VALUES (?, ?, ?, ?);
                """,
                (node_id, points, reason, now),
            )

    def record_strike(self, node_id: str, max_strikes: int = 3) -> bool:
        """
        Record a failure strike. If consecutive strikes reach max_strikes,
        mark the node dead. Returns True if node was killed on this strike.
        """
        with self._get_connection() as conn:
            cur = conn.execute(
                "SELECT consecutive_zero_runs FROM nodes WHERE node_id = ?",
                (node_id,),
            )
            row = cur.fetchone()
            if not row:
                return False

            new_strikes = int(row["consecutive_zero_runs"]) + 1
            is_dead = 1 if new_strikes >= max_strikes else 0

            conn.execute(
                """
                UPDATE nodes
                SET consecutive_zero_runs = ?,
                    is_dead = CASE WHEN ? = 1 THEN 1 ELSE is_dead END
                WHERE node_id = ?;
                """,
                (new_strikes, is_dead, node_id),
            )
            return bool(is_dead)

    def reset_strikes(self, node_id: str) -> None:
        """Reset the consecutive failure strikes counter to 0."""
        with self._get_connection() as conn:
            conn.execute(
                "UPDATE nodes SET consecutive_zero_runs = 0 WHERE node_id = ?",
                (node_id,),
            )

    def reset_alive_node_scores(self, node_ids: list[str] | None = None) -> int:
        """
        Reset cumulative_score to 0 and current_tournament_rank to NULL for alive nodes (is_dead = 0).
        Dead nodes (is_dead = 1) remain untouched.
        If node_ids is specified, only resets alive nodes within that list; otherwise resets all alive nodes.
        Returns the number of affected alive node records.
        """
        with self._get_connection() as conn:
            if node_ids is not None:
                if not node_ids:
                    return 0
                placeholders = ",".join("?" for _ in node_ids)
                cur = conn.execute(
                    f"""
                    UPDATE nodes
                    SET cumulative_score = 0,
                        current_tournament_rank = NULL
                    WHERE is_dead = 0 AND node_id IN ({placeholders});
                    """,
                    tuple(node_ids),
                )
                affected = cur.rowcount
                conn.execute(
                    f"""
                    DELETE FROM scores_history
                    WHERE node_id IN (SELECT node_id FROM nodes WHERE is_dead = 0 AND node_id IN ({placeholders}));
                    """,
                    tuple(node_ids),
                )
                return affected
            else:
                cur = conn.execute(
                    """
                    UPDATE nodes
                    SET cumulative_score = 0,
                        current_tournament_rank = NULL
                    WHERE is_dead = 0;
                    """
                )
                affected = cur.rowcount
                conn.execute(
                    """
                    DELETE FROM scores_history
                    WHERE node_id IN (SELECT node_id FROM nodes WHERE is_dead = 0);
                    """
                )
                return affected

    # -------------------------------------------------------------------------
    # Geo Cache Operations
    # -------------------------------------------------------------------------

    def get_cached_geo(self, ip: str, ttl_days: int = 14) -> dict[str, Any] | None:
        """Retrieve cached GeoIP data if unexpired."""
        if not ip:
            return None
        ttl_seconds = ttl_days * 86400
        now = time.time()

        with self._get_connection() as conn:
            cur = conn.execute("SELECT * FROM geo_cache WHERE ip = ?", (ip,))
            row = cur.fetchone()
            if not row:
                return None

            if (now - float(row["updated_at"])) > ttl_seconds:
                return None

            return {
                "ip": row["ip"],
                "country_code": row["country_code"] or "",
                "isp": row["isp"] or "",
                "google_country": row["google_country"] or "",
                "is_google_bad": bool(row["is_google_bad"]),
                "updated_at": float(row["updated_at"]),
            }

    def set_cached_geo(self, ip: str, data: dict[str, Any]) -> None:
        """Upsert a GeoIP resolution entry into geo_cache."""
        now = time.time()
        updated_at = float(data.get("updated_at") or now)

        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO geo_cache (ip, country_code, isp, google_country, is_google_bad, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    country_code = excluded.country_code,
                    isp = excluded.isp,
                    google_country = excluded.google_country,
                    is_google_bad = excluded.is_google_bad,
                    updated_at = excluded.updated_at;
                """,
                (
                    ip,
                    data.get("country_code", ""),
                    data.get("isp", ""),
                    data.get("google_country", ""),
                    1 if data.get("is_google_bad") else 0,
                    updated_at,
                ),
            )

    # -------------------------------------------------------------------------
    # GreyNoise Cache Operations
    # -------------------------------------------------------------------------

    def get_cached_greynoise(self, ip: str, ttl_days: int = 7) -> dict[str, Any] | None:
        """Retrieve cached GreyNoise IP reputation data if unexpired."""
        if not ip:
            return None
        ttl_seconds = ttl_days * 86400
        now = time.time()

        with self._get_connection() as conn:
            cur = conn.execute("SELECT * FROM greynoise_cache WHERE ip = ?", (ip,))
            row = cur.fetchone()
            if not row:
                return None

            if (now - float(row["updated_at"])) > ttl_seconds:
                return None

            return {
                "ip": row["ip"],
                "status": row["status"] or "",
                "classification": row["classification"] or "unknown",
                "noise": bool(row["noise"]),
                "common_business_services": bool(row["common_business_services"]),
                "trust_level": row["trust_level"] or "",
                "is_dirty": bool(row["is_dirty"]),
                "dirty_reason": row["dirty_reason"] or "",
                "updated_at": float(row["updated_at"]),
            }

    def set_cached_greynoise(self, ip: str, data: dict[str, Any]) -> None:
        """Upsert a GreyNoise reputation entry into greynoise_cache."""
        now = time.time()
        updated_at = float(data.get("updated_at") or now)

        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO greynoise_cache (
                    ip, status, classification, noise, common_business_services,
                    trust_level, is_dirty, dirty_reason, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    status = excluded.status,
                    classification = excluded.classification,
                    noise = excluded.noise,
                    common_business_services = excluded.common_business_services,
                    trust_level = excluded.trust_level,
                    is_dirty = excluded.is_dirty,
                    dirty_reason = excluded.dirty_reason,
                    updated_at = excluded.updated_at;
                """,
                (
                    ip,
                    data.get("status", ""),
                    data.get("classification", "unknown"),
                    1 if data.get("noise") else 0,
                    1 if data.get("common_business_services") else 0,
                    str(data.get("trust_level", "")),
                    1 if data.get("is_dirty") else 0,
                    data.get("dirty_reason", ""),
                    updated_at,
                ),
            )

    # -------------------------------------------------------------------------
    # Subrank & Metrics Operations
    # -------------------------------------------------------------------------

    def record_subrank_probe(
        self,
        source_url: str,
        network: str,
        tested: int,
        alive: int,
        wilson_score: float,
    ) -> None:
        """Record an empirical subscription probe run."""
        now = time.time()
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO subrank_history (
                    source_url, network, samples_tested, samples_alive, wilson_score, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?);
                """,
                (source_url, network, tested, alive, wilson_score, now),
            )

    def get_subrank_leaderboard(self) -> list[dict[str, Any]]:
        """Return aggregated leaderboard of subscription sources ranked by Wilson score."""
        with self._get_connection() as conn:
            cur = conn.execute(
                """
                SELECT
                    source_url,
                    network,
                    SUM(samples_tested) AS total_tested,
                    SUM(samples_alive) AS total_alive,
                    AVG(wilson_score) AS avg_wilson_score,
                    MAX(wilson_score) AS best_wilson_score,
                    MAX(timestamp) AS last_probe_time
                FROM subrank_history
                GROUP BY source_url, network
                ORDER BY avg_wilson_score DESC;
                """
            )
            return [dict(row) for row in cur.fetchall()]

    def get_stats(self) -> dict[str, Any]:
        """Return aggregate statistics across all nodes and test history."""
        with self._get_connection() as conn:
            total_nodes = conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]
            active_nodes = conn.execute("SELECT COUNT(*) FROM nodes WHERE is_dead = 0").fetchone()[0]
            dead_nodes = conn.execute("SELECT COUNT(*) FROM nodes WHERE is_dead = 1").fetchone()[0]
            tested_nodes = conn.execute(
                """
                SELECT COUNT(*) FROM nodes
                WHERE http_latency_ms IS NOT NULL
                   OR last_speed_mbps IS NOT NULL
                   OR effective_speed_mbps IS NOT NULL
                   OR exit_ip IS NOT NULL
                   OR consecutive_zero_runs > 0
                   OR is_dead = 1
                """
            ).fetchone()[0]
            total_sources = conn.execute(
                "SELECT COUNT(DISTINCT source_url) FROM subrank_history"
            ).fetchone()[0]
            total_runs = conn.execute("SELECT COUNT(*) FROM scores_history").fetchone()[0]

            lat_row = conn.execute(
                "SELECT AVG(http_latency_ms) FROM nodes WHERE http_latency_ms IS NOT NULL AND is_dead = 0"
            ).fetchone()[0]
            avg_latency = round(float(lat_row), 2) if lat_row is not None else 0.0

            return {
                "total_nodes": total_nodes,
                "active_nodes": active_nodes,
                "dead_nodes": dead_nodes,
                "tested_nodes": tested_nodes,
                "total_sources": total_sources,
                "total_runs": total_runs,
                "avg_latency": avg_latency,
            }
