"""Ingestion stage: loads proxy nodes from subscriptions, local files, and database."""
from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
import random
import time
from typing import Any
import httpx

from src.events.models import IngestProgress, StageDiagnostic
from src.parser.fingerprint import BlacklistMatcher, generate_endpoint_key
from src.parser.uri_parser import ParsedNode, extract_uris_from_text, parse_uri
from src.pipeline.base import Stage, register_stage
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)


@register_stage("ingest")
class IngestStage(Stage):
    """
    Ingests candidate proxy nodes from subscriptions, local text files, and database.
    Optionally pre-filters against blacklist/dead/duplicates, samples round-robin, and syncs to SQLite.
    """

    stage_name = "ingest"

    def __init__(
        self,
        from_sources: list[str] | None = None,
        sort_sources_by_subrank: bool = False,
        sync_to_db: bool = True,
        limit: int | None = None,
        timeout_sec: float = 15.0,
        max_per_source: int | None = None,
        pre_filter: bool = False,
        sampling_strategy: str = "sequential",
        prioritize_first_source: bool = False,
        **extra_params: Any,
    ) -> None:
        super().__init__(**extra_params)
        # Support YAML key 'from' as alias for 'from_sources'
        sources = from_sources or extra_params.get("from") or ["nodes", "subscriptions"]
        if isinstance(sources, str):
            sources = [sources]
        self.from_sources = sources
        self.sort_sources_by_subrank = sort_sources_by_subrank
        self.sync_to_db = sync_to_db
        self.limit = limit
        self.timeout_sec = max(1.0, float(timeout_sec))
        self.max_per_source = max_per_source if (max_per_source is None or max_per_source > 0) else None
        self.pre_filter = bool(pre_filter)
        self.sampling_strategy = str(sampling_strategy or "sequential").strip().lower()
        self.prioritize_first_source = bool(prioritize_first_source)

    def _cap_source_uris(self, uris: list[str]) -> list[str]:
        """Randomly sample extracted URIs when a source exceeds max_per_source."""
        if self.max_per_source and len(uris) > self.max_per_source:
            return random.sample(uris, self.max_per_source)
        return uris

    @staticmethod
    def _load_dead_node_ids(db: Any) -> tuple[set[str], bool]:
        """Bulk-load dead node_ids from SQLite when _get_connection is available."""
        get_conn = getattr(db, "_get_connection", None)
        if not callable(get_conn):
            return set(), False
        try:
            with get_conn() as conn:
                rows = conn.execute("SELECT node_id FROM nodes WHERE is_dead = 1").fetchall()
            return {str(row[0]) for row in rows if row and row[0]}, True
        except Exception as err:
            logger.debug("Bulk dead node query skipped: %s", err)
            return set(), False

    async def _fetch_subscription_detailed(
        self, client: httpx.AsyncClient, url: str
    ) -> tuple[list[str], int | None, int | None, float, str | None]:
        """Fetch remote subscription payload and return (uris, capped_from, http_status, elapsed_ms, error)."""
        t0 = time.perf_counter()
        if getattr(self._fetch_subscription, "__func__", None) is not IngestStage._fetch_subscription:
            uris = await self._fetch_subscription(client, url)
            return uris, None, 200 if uris else None, round((time.perf_counter() - t0) * 1000.0, 1), None

        try:
            last_err: str | None = None
            last_status: int | None = None
            for attempt in range(2):
                resp = await client.get(url, timeout=self.timeout_sec)
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                last_status = resp.status_code
                if resp.status_code == 200:
                    extracted = extract_uris_from_text(resp.text)
                    capped = extracted if self.pre_filter else self._cap_source_uris(extracted)
                    capped_from = len(extracted) if len(extracted) > len(capped) else None
                    return capped, capped_from, resp.status_code, elapsed_ms, None
                last_err = f"HTTP {resp.status_code}"
                if resp.status_code in (429, 502, 503, 504) and attempt == 0:
                    await asyncio.sleep(1.0)
                    continue
                return [], None, last_status, elapsed_ms, last_err
            return [], None, last_status, round((time.perf_counter() - t0) * 1000.0, 1), last_err
        except Exception as err:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            logger.warning("Failed to fetch subscription URL '%s': %s", url, err)
            return [], None, None, elapsed_ms, str(err)

    async def _fetch_subscription(self, client: httpx.AsyncClient, url: str) -> list[str]:
        """Fetch remote subscription payload and extract share URIs."""
        uris, _, _, _, _ = await self._fetch_subscription_detailed(client, url)
        return uris

    def _select_candidates(
        self,
        local_candidates: list[NodeCandidate],
        remote_buckets: list[list[NodeCandidate]],
    ) -> list[NodeCandidate]:
        """Select candidates sequentially or via fair shuffled round-robin across remote buckets."""
        if self.sampling_strategy != "round_robin":
            combined = list(local_candidates)
            for bucket in remote_buckets:
                combined.extend(bucket)
            if self.limit is not None and self.limit > 0:
                return combined[: self.limit]
            return combined

        selected: list[NodeCandidate] = list(local_candidates)
        remaining_limit = (
            max(0, self.limit - len(selected))
            if (self.limit is not None and self.limit > 0)
            else None
        )
        if remaining_limit == 0:
            return selected[: self.limit]

        other_buckets = remote_buckets
        if self.prioritize_first_source and remote_buckets:
            first_bucket = remote_buckets[0]
            if remaining_limit is not None:
                take = first_bucket[:remaining_limit]
                selected.extend(take)
                remaining_limit -= len(take)
            else:
                selected.extend(first_bucket)
            other_buckets = remote_buckets[1:]

        if remaining_limit == 0:
            return selected

        shuffled_buckets = [list(bucket) for bucket in other_buckets if bucket]
        for bucket in shuffled_buckets:
            random.shuffle(bucket)

        idx = 0
        while shuffled_buckets:
            next_round: list[list[NodeCandidate]] = []
            for bucket in shuffled_buckets:
                if remaining_limit is not None and remaining_limit <= 0:
                    return selected
                if idx < len(bucket):
                    selected.append(bucket[idx])
                    if remaining_limit is not None:
                        remaining_limit -= 1
                if idx + 1 < len(bucket):
                    next_round.append(bucket)
            shuffled_buckets = next_round
            idx += 1

        return selected

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        """Execute node ingestion across specified data sources."""
        local_candidates: list[NodeCandidate] = []
        remote_buckets: list[list[NodeCandidate]] = []
        source_counter = 0

        blacklist_matcher = BlacklistMatcher(ctx.config.paths.blacklist_file) if self.pre_filter else None
        dead_ids, has_bulk_dead_ids = (
            self._load_dead_node_ids(ctx.db) if self.pre_filter else (set(), False)
        )
        seen_endpoints: set[str] = set()

        def _accept_pre_filter(parsed: ParsedNode) -> bool:
            if not self.pre_filter:
                return True
            if blacklist_matcher and blacklist_matcher.is_blacklisted(parsed):
                return False
            if parsed.node_id in dead_ids:
                return False
            ep_key = generate_endpoint_key(parsed)
            if ep_key in seen_endpoints:
                return False
            seen_endpoints.add(ep_key)
            return True

        # 1. Load active nodes from SQLite database
        if "database" in self.from_sources:
            t0 = time.perf_counter()
            db_records = ctx.db.get_active_nodes()
            parsed_db = 0
            failed_db = 0
            for rec in db_records:
                parsed = parse_uri(rec.raw_uri)
                if parsed:
                    parsed_db += 1
                    if _accept_pre_filter(parsed):
                        candidate = NodeCandidate.from_node_record(rec, parsed)
                        candidate.source_url = "database"
                        local_candidates.append(candidate)
                else:
                    failed_db += 1
            source_counter += 1
            ctx.event_bus.publish(
                IngestProgress(
                    source=str(ctx.config.paths.database_path),
                    source_type="database",
                    completed=source_counter,
                    total=0,
                    extracted_count=len(db_records),
                    parsed_count=parsed_db,
                    failed_parse_count=failed_db,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                )
            )
            logger.info("Ingested %d active node(s) from database.", len(db_records))

        loaded_files: set[Path] = set()

        def _ingest_local_file(path: Path, source_url: str, deduplicate: bool = True) -> None:
            nonlocal source_counter
            if deduplicate and path.resolve() in loaded_files:
                return
            t0 = time.perf_counter()
            try:
                if deduplicate:
                    loaded_files.add(path.resolve())
                content = path.read_text(encoding="utf-8", errors="ignore")
                uris = extract_uris_from_text(content)
                parsed_cnt = 0
                failed_cnt = 0
                for uri in uris:
                    parsed = parse_uri(uri)
                    if parsed:
                        parsed_cnt += 1
                        if _accept_pre_filter(parsed):
                            local_candidates.append(NodeCandidate(node=parsed, source_url=source_url))
                    else:
                        failed_cnt += 1
                source_counter += 1
                ctx.event_bus.publish(
                    IngestProgress(
                        source=str(path),
                        source_type="file",
                        completed=source_counter,
                        total=0,
                        extracted_count=len(uris),
                        parsed_count=parsed_cnt,
                        failed_parse_count=failed_cnt,
                        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                    )
                )
                logger.info("Ingested %d node(s) from %s file %s.", len(uris), source_url, path)
            except Exception as err:
                logger.error("Error reading %s file %s: %s", source_url, path, err)
                source_counter += 1
                ctx.event_bus.publish(
                    IngestProgress(
                        source=str(path),
                        source_type="file",
                        completed=source_counter,
                        total=0,
                        error=str(err),
                    )
                )

        # 2. Load from local nodes file
        if "nodes" in self.from_sources:
            nodes_file = ctx.config.paths.nodes_file
            target_nodes = (
                nodes_file
                if nodes_file.is_file()
                else getattr(ctx.config.paths, "input_file", Path("data/input.txt"))
            )
            if target_nodes.is_file():
                _ingest_local_file(target_nodes, "local")

        # 3. Load from shared input file
        if "input" in self.from_sources:
            inp_file = getattr(ctx.config.paths, "input_file", Path("data/input.txt"))
            target_p = inp_file if inp_file.is_file() else ctx.config.paths.nodes_file
            if target_p.is_file():
                _ingest_local_file(target_p, "input")
            else:
                ctx.event_bus.publish(
                    StageDiagnostic(
                        stage_name=self.stage_name,
                        severity="warning",
                        title="Input file not found",
                        detail=f"Configured input file '{target_p}' does not exist.",
                        target=str(target_p),
                    )
                )

        # 4. Load from shared output file
        if "output" in self.from_sources:
            out_file = getattr(ctx.config.paths, "output_file", Path("data/output.txt"))
            if out_file.is_file():
                _ingest_local_file(out_file, "output", deduplicate=False)

        # 5. Load from custom files or direct subscription URLs
        remote_urls: list[str] = []
        for src in self.from_sources:
            if src in ("database", "nodes", "input", "output"):
                continue

            if src == "subscriptions":
                subs_file = ctx.config.paths.subscriptions_file
                if subs_file.is_file():
                    with open(subs_file, "r", encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            u = line.strip()
                            if u and not u.startswith("#") and u not in remote_urls:
                                remote_urls.append(u)
                else:
                    ctx.event_bus.publish(
                        StageDiagnostic(
                            stage_name=self.stage_name,
                            severity="warning",
                            title="Subscriptions file not found",
                            detail=f"Configured subscriptions file '{subs_file}' does not exist.",
                            target=str(subs_file),
                        )
                    )
                extra_subs = os.getenv("XFLOW_EXTRA_SUBSCRIPTIONS", "")
                if extra_subs.strip():
                    for line in extra_subs.splitlines():
                        u = line.strip()
                        if u and not u.startswith("#") and u not in remote_urls:
                            remote_urls.append(u)
            elif src.startswith("http://") or src.startswith("https://"):
                remote_urls.append(src)
            else:
                # Local custom file path
                p = Path(src)
                if p.is_file():
                    _ingest_local_file(p, str(p), deduplicate=False)

        # 6. Sort remote URLs by historical Wilson score if requested
        if remote_urls and self.sort_sources_by_subrank:
            leaderboard = ctx.db.get_subrank_leaderboard()
            score_map = {row["source_url"]: float(row["avg_wilson_score"]) for row in leaderboard}
            remote_urls.sort(key=lambda u: score_map.get(u, 0.0), reverse=True)

        # 7. Concurrently fetch all remote subscriptions
        if remote_urls:
            ctx.sources.extend(remote_urls)
            async with httpx.AsyncClient(timeout=self.timeout_sec, follow_redirects=True) as client:
                tasks = [self._fetch_subscription_detailed(client, url) for url in remote_urls]
                results = await asyncio.gather(*tasks, return_exceptions=True)

                total_remote = len(remote_urls)
                for idx, (url, res) in enumerate(zip(remote_urls, results), start=1):
                    if isinstance(res, tuple):
                        uris, capped_from, status_code, elapsed_ms, err_msg = res
                        parsed_cnt = 0
                        failed_cnt = 0
                        bucket: list[NodeCandidate] = []
                        for uri in uris:
                            parsed = parse_uri(uri)
                            if parsed:
                                parsed_cnt += 1
                                if _accept_pre_filter(parsed):
                                    bucket.append(NodeCandidate(node=parsed, source_url=url))
                            else:
                                failed_cnt += 1
                        if self.pre_filter and self.max_per_source and len(bucket) > self.max_per_source:
                            capped_from = capped_from or len(bucket)
                            bucket = random.sample(bucket, self.max_per_source)
                        remote_buckets.append(bucket)
                        ctx.event_bus.publish(
                            IngestProgress(
                                source=url,
                                source_type="subscription",
                                completed=idx,
                                total=total_remote,
                                extracted_count=len(uris),
                                parsed_count=parsed_cnt,
                                failed_parse_count=failed_cnt,
                                capped_from=capped_from,
                                http_status=status_code,
                                elapsed_ms=elapsed_ms,
                                error=err_msg,
                            )
                        )
                    elif isinstance(res, Exception):
                        remote_buckets.append([])
                        ctx.event_bus.publish(
                            IngestProgress(
                                source=url,
                                source_type="subscription",
                                completed=idx,
                                total=total_remote,
                                error=str(res),
                            )
                        )

        # 8. Select final candidates (before DB sync when pre_filter=True)
        if self.pre_filter:
            selected_candidates = self._select_candidates(local_candidates, remote_buckets)
        else:
            selected_candidates = list(local_candidates)
            for bucket in remote_buckets:
                selected_candidates.extend(bucket)

        # 9. Synchronize and hydrate from SQLite database
        if self.sync_to_db:
            hydrated_candidates: list[NodeCandidate] = []
            for candidate in selected_candidates:
                db_rec = ctx.db.get_node(candidate.node_id)
                if self.pre_filter and not has_bulk_dead_ids and db_rec and db_rec.is_dead:
                    continue

                seq_id = ctx.db.upsert_node(candidate.to_node_record())
                candidate.seq_id = seq_id

                if db_rec is None:
                    db_rec = ctx.db.get_node(candidate.node_id)
                if db_rec:
                    candidate.cumulative_score = db_rec.cumulative_score
                    candidate.consecutive_zero_runs = db_rec.consecutive_zero_runs
                    candidate.is_dead = bool(db_rec.is_dead)
                    if db_rec.exit_ip:
                        candidate.exit_ip = db_rec.exit_ip
                    if db_rec.geo_country:
                        candidate.country_code = db_rec.geo_country
                    if db_rec.isp:
                        candidate.isp = db_rec.isp
                    if db_rec.google_country:
                        candidate.google_country = db_rec.google_country
                    candidate.is_google_bad = bool(db_rec.is_google_bad)
                hydrated_candidates.append(candidate)
            selected_candidates = hydrated_candidates

        # 10. Apply legacy limit only when pre_filter=False
        if not self.pre_filter and self.limit is not None and self.limit > 0:
            selected_candidates = selected_candidates[: self.limit]

        ctx.candidates.extend(selected_candidates)
        logger.info("Total candidates after IngestStage: %d", len(ctx.candidates))
        return ctx
