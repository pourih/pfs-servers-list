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
from src.parser.uri_parser import ParsedNode, extract_uris_from_text, parse_uri
from src.pipeline.base import Stage, register_stage
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)


@register_stage("ingest")
class IngestStage(Stage):
    """
    Ingests candidate proxy nodes from subscriptions, local text files, and database.
    Optionally syncs and hydrates node records from SQLite.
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

    def _cap_source_uris(self, uris: list[str]) -> list[str]:
        """Randomly sample extracted URIs when a source exceeds max_per_source."""
        if self.max_per_source and len(uris) > self.max_per_source:
            return random.sample(uris, self.max_per_source)
        return uris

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
                    capped = self._cap_source_uris(extracted)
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

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        """Execute node ingestion across specified data sources."""
        ingested_candidates: list[NodeCandidate] = []
        source_counter = 0

        # 1. Load active nodes from SQLite database
        if "database" in self.from_sources:
            t0 = time.perf_counter()
            db_records = ctx.db.get_active_nodes()
            parsed_db = 0
            failed_db = 0
            for rec in db_records:
                parsed = parse_uri(rec.raw_uri)
                if parsed:
                    candidate = NodeCandidate.from_node_record(rec, parsed)
                    candidate.source_url = "database"
                    ingested_candidates.append(candidate)
                    parsed_db += 1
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

        # 2. Load from local nodes file
        if "nodes" in self.from_sources:
            nodes_file = ctx.config.paths.nodes_file
            target_nodes = (
                nodes_file
                if nodes_file.is_file()
                else getattr(ctx.config.paths, "input_file", Path("data/input.txt"))
            )
            if target_nodes.is_file():
                t0 = time.perf_counter()
                try:
                    loaded_files.add(target_nodes.resolve())
                    content = target_nodes.read_text(encoding="utf-8", errors="ignore")
                    uris = extract_uris_from_text(content)
                    parsed_cnt = 0
                    failed_cnt = 0
                    for uri in uris:
                        parsed = parse_uri(uri)
                        if parsed:
                            ingested_candidates.append(
                                NodeCandidate(node=parsed, source_url="local")
                            )
                            parsed_cnt += 1
                        else:
                            failed_cnt += 1
                    source_counter += 1
                    ctx.event_bus.publish(
                        IngestProgress(
                            source=str(target_nodes),
                            source_type="file",
                            completed=source_counter,
                            total=0,
                            extracted_count=len(uris),
                            parsed_count=parsed_cnt,
                            failed_parse_count=failed_cnt,
                            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                        )
                    )
                    logger.info("Ingested %d node(s) from local file %s.", len(uris), target_nodes)
                except Exception as err:
                    logger.error("Error reading nodes file %s: %s", target_nodes, err)
                    source_counter += 1
                    ctx.event_bus.publish(
                        IngestProgress(
                            source=str(target_nodes),
                            source_type="file",
                            completed=source_counter,
                            total=0,
                            error=str(err),
                        )
                    )

        # 3. Load from shared input file
        if "input" in self.from_sources:
            inp_file = getattr(ctx.config.paths, "input_file", Path("data/input.txt"))
            target_p = inp_file if inp_file.is_file() else ctx.config.paths.nodes_file
            if target_p.is_file() and target_p.resolve() not in loaded_files:
                t0 = time.perf_counter()
                try:
                    loaded_files.add(target_p.resolve())
                    content = target_p.read_text(encoding="utf-8", errors="ignore")
                    uris = extract_uris_from_text(content)
                    parsed_cnt = 0
                    failed_cnt = 0
                    for uri in uris:
                        parsed = parse_uri(uri)
                        if parsed:
                            ingested_candidates.append(
                                NodeCandidate(node=parsed, source_url="input")
                            )
                            parsed_cnt += 1
                        else:
                            failed_cnt += 1
                    source_counter += 1
                    ctx.event_bus.publish(
                        IngestProgress(
                            source=str(target_p),
                            source_type="file",
                            completed=source_counter,
                            total=0,
                            extracted_count=len(uris),
                            parsed_count=parsed_cnt,
                            failed_parse_count=failed_cnt,
                            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                        )
                    )
                    logger.info("Ingested %d node(s) from input file %s.", len(uris), target_p)
                except Exception as err:
                    logger.error("Error reading input file %s: %s", target_p, err)
                    source_counter += 1
                    ctx.event_bus.publish(
                        IngestProgress(
                            source=str(target_p),
                            source_type="file",
                            completed=source_counter,
                            total=0,
                            error=str(err),
                        )
                    )
            elif not target_p.is_file():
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
                t0 = time.perf_counter()
                try:
                    content = out_file.read_text(encoding="utf-8", errors="ignore")
                    uris = extract_uris_from_text(content)
                    parsed_cnt = 0
                    failed_cnt = 0
                    for uri in uris:
                        parsed = parse_uri(uri)
                        if parsed:
                            ingested_candidates.append(
                                NodeCandidate(node=parsed, source_url="output")
                            )
                            parsed_cnt += 1
                        else:
                            failed_cnt += 1
                    source_counter += 1
                    ctx.event_bus.publish(
                        IngestProgress(
                            source=str(out_file),
                            source_type="file",
                            completed=source_counter,
                            total=0,
                            extracted_count=len(uris),
                            parsed_count=parsed_cnt,
                            failed_parse_count=failed_cnt,
                            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                        )
                    )
                    logger.info("Ingested %d node(s) from output file %s.", len(uris), out_file)
                except Exception as err:
                    logger.error("Error reading output file %s: %s", out_file, err)
                    source_counter += 1
                    ctx.event_bus.publish(
                        IngestProgress(
                            source=str(out_file),
                            source_type="file",
                            completed=source_counter,
                            total=0,
                            error=str(err),
                        )
                    )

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
                    t0 = time.perf_counter()
                    try:
                        content = p.read_text(encoding="utf-8", errors="ignore")
                        uris = extract_uris_from_text(content)
                        parsed_cnt = 0
                        failed_cnt = 0
                        for uri in uris:
                            parsed = parse_uri(uri)
                            if parsed:
                                ingested_candidates.append(
                                    NodeCandidate(node=parsed, source_url=str(p))
                                )
                                parsed_cnt += 1
                            else:
                                failed_cnt += 1
                        source_counter += 1
                        ctx.event_bus.publish(
                            IngestProgress(
                                source=str(p),
                                source_type="file",
                                completed=source_counter,
                                total=0,
                                extracted_count=len(uris),
                                parsed_count=parsed_cnt,
                                failed_parse_count=failed_cnt,
                                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                            )
                        )
                        logger.info("Ingested %d node(s) from custom path %s.", len(uris), p)
                    except Exception as err:
                        logger.error("Error reading custom file %s: %s", p, err)
                        source_counter += 1
                        ctx.event_bus.publish(
                            IngestProgress(
                                source=str(p),
                                source_type="file",
                                completed=source_counter,
                                total=0,
                                error=str(err),
                            )
                        )

        # 4. Sort remote URLs by historical Wilson score if requested
        if remote_urls and self.sort_sources_by_subrank:
            leaderboard = ctx.db.get_subrank_leaderboard()
            score_map = {row["source_url"]: float(row["avg_wilson_score"]) for row in leaderboard}
            remote_urls.sort(key=lambda u: score_map.get(u, 0.0), reverse=True)

        # 5. Concurrently fetch all remote subscriptions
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
                        for uri in uris:
                            parsed = parse_uri(uri)
                            if parsed:
                                ingested_candidates.append(
                                    NodeCandidate(node=parsed, source_url=url)
                                )
                                parsed_cnt += 1
                            else:
                                failed_cnt += 1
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
                        ctx.event_bus.publish(
                            IngestProgress(
                                source=url,
                                source_type="subscription",
                                completed=idx,
                                total=total_remote,
                                error=str(res),
                            )
                        )

        # 6. Synchronize and hydrate from SQLite database
        if self.sync_to_db:
            for candidate in ingested_candidates:
                seq_id = ctx.db.upsert_node(candidate.to_node_record())
                candidate.seq_id = seq_id

                # Hydrate any pre-existing fields from DB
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

        # 7. Apply optional limit
        if self.limit is not None and self.limit > 0:
            ingested_candidates = ingested_candidates[: self.limit]

        ctx.candidates.extend(ingested_candidates)
        logger.info("Total candidates after IngestStage: %d", len(ctx.candidates))
        return ctx
