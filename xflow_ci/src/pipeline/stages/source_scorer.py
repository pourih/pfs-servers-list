"""Source scorer stage: empirical subscription benchmarking with Wilson lower bound confidence."""
from __future__ import annotations

import asyncio
import logging
import math
import random
import ssl
import struct
import time
from typing import Any
from urllib.parse import urlsplit
import httpx

from src.core.config_builder import build_batch_xray_config, is_node_valid_for_xray
from src.core.runner import XrayBatchRunner
from src.events.models import StageDiagnostic, SubrankProgress
from src.parser.fingerprint import generate_endpoint_key
from src.pipeline.base import Stage, register_stage
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)

# Shared unverified SSLContext avoids reloading CA bundles on every node probe.
_INSECURE_SSL_CONTEXT = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
_INSECURE_SSL_CONTEXT.check_hostname = False
_INSECURE_SSL_CONTEXT.verify_mode = ssl.CERT_NONE


def wilson_lower_bound(alive: int, total: int, z: float = 1.96) -> float:
    """
    Compute Wilson score interval lower bound for 95% confidence (z=1.96).
    Provides conservative binomial probability estimation for subscription quality.
    """
    if total <= 0 or alive < 0:
        return 0.0

    p = alive / total
    denominator = 1.0 + (z * z) / total
    centre = p + (z * z) / (2.0 * total)
    factor = z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)
    score = (centre - factor) / denominator
    return max(0.0, min(1.0, float(score)))


async def _socks5_http_ping(port: int, test_url: str) -> bool | None:
    """
    Fast SOCKS5 + plain HTTP/1.1 GET probe over loopback without per-node httpx/SSL allocation.
    Returns True/False on definitive HTTP status, or None if redirects/HTTPS require httpx fallback.
    """
    parsed = urlsplit(test_url)
    if parsed.scheme != "http" or not parsed.hostname:
        return None

    host = parsed.hostname
    target_port = parsed.port or 80
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    host_bytes = host.encode("ascii", errors="ignore")
    if not host_bytes or len(host_bytes) > 255:
        return None

    writer: asyncio.StreamWriter | None = None
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)

        # SOCKS5 greeting: version 5, 1 auth method (no auth = 0x00)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        greeting = await reader.readexactly(2)
        if greeting != b"\x05\x00":
            return False

        # SOCKS5 CONNECT domain request: VER=5, CMD=1, RSV=0, ATYP=3 (domain)
        req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack("!H", target_port)
        writer.write(req)
        await writer.drain()

        reply_hdr = await reader.readexactly(4)
        if reply_hdr[0] != 5 or reply_hdr[1] != 0:
            return False

        atyp = reply_hdr[3]
        if atyp == 1:
            await reader.readexactly(6)
        elif atyp == 3:
            alen = (await reader.readexactly(1))[0]
            await reader.readexactly(alen + 2)
        elif atyp == 4:
            await reader.readexactly(18)

        host_hdr = f"{host}:{target_port}" if parsed.port else host
        http_req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"User-Agent: curl/8.5.0\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(http_req)
        await writer.drain()

        status_line = await reader.readline()
        parts = status_line.split(b" ", 2)
        if len(parts) < 2:
            return False
        code = int(parts[1])
        if code in (200, 204):
            return True
        if 300 <= code < 400:
            return None
        return False
    except Exception:
        return False
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


@register_stage("source_scorer")
class SourceScorerStage(Stage):
    """
    Benchmarks subscription sources by sampling candidate nodes and testing liveness.
    Deduplicates per source before sampling and across sources before probing so shared
    nodes are tested once, batches across subscriptions into shared Xray instances,
    persists Wilson lower bound scores, and reorders candidates round-robin.
    """

    stage_name = "source_scorer"

    def __init__(
        self,
        sample_size: int = 20,
        sample_strategy: str = "random",
        test_url: str = "http://cp.cloudflare.com/generate_204",
        timeout: float | None = None,
        timeout_sec: float | None = None,
        concurrency: int = 80,
        batch_size: int = 120,
        dedup_by: str | None = "addr_port",
        drop_sampled_only: bool = False,
        reorder_candidates: bool | None = None,
        round_robin: bool | None = None,
        record_subrank: bool = True,
        **extra_params: Any,
    ) -> None:
        super().__init__(**extra_params)
        self.sample_size = max(1, sample_size)
        self.sample_strategy = sample_strategy.lower().strip()
        self.test_url = test_url
        self.timeout = timeout if timeout is not None else (timeout_sec if timeout_sec is not None else 2.5)
        self.concurrency = max(1, concurrency)
        self.batch_size = max(1, batch_size)
        self.dedup_by = dedup_by.lower() if dedup_by else None
        self.drop_sampled_only = drop_sampled_only
        self.record_subrank = record_subrank

        if round_robin is not None:
            self.reorder_candidates = round_robin
        elif reorder_candidates is not None:
            self.reorder_candidates = reorder_candidates
        else:
            self.reorder_candidates = True

    def _dedup_candidates(self, candidates: list[NodeCandidate]) -> list[NodeCandidate]:
        """Deduplicate candidates within a single subscription source."""
        if self.dedup_by == "fingerprint":
            seen_ids: set[str] = set()
            deduped: list[NodeCandidate] = []
            for cand in candidates:
                if cand.node_id not in seen_ids:
                    seen_ids.add(cand.node_id)
                    deduped.append(cand)
            return deduped

        if self.dedup_by == "addr_port":
            seen_endpoints: set[str] = set()
            deduped = []
            for cand in candidates:
                ep = generate_endpoint_key(cand.node)
                if ep not in seen_endpoints:
                    seen_endpoints.add(ep)
                    deduped.append(cand)
            return deduped

        return candidates

    def _select_sample(self, candidates: list[NodeCandidate]) -> list[NodeCandidate]:
        """Select up to sample_size candidates according to sample_strategy."""
        if len(candidates) <= self.sample_size:
            return list(candidates)
        if self.sample_strategy == "random":
            return random.sample(candidates, self.sample_size)
        return list(candidates[: self.sample_size])

    async def _test_node_ping(
        self,
        sem: asyncio.Semaphore,
        port: int,
        test_url: str,
    ) -> bool:
        """Attempt quick HTTP probe through node SOCKS proxy with a hard wall-clock timeout."""
        async with sem:
            async def _do_ping() -> bool:
                fast_res = await _socks5_http_ping(port, test_url)
                if fast_res is not None:
                    return fast_res

                proxy_url = f"socks5://127.0.0.1:{port}"
                async with httpx.AsyncClient(
                    proxy=proxy_url,
                    verify=_INSECURE_SSL_CONTEXT,
                    timeout=httpx.Timeout(self.timeout),
                    follow_redirects=True,
                ) as client:
                    resp = await client.get(test_url)
                    return resp.status_code in (200, 204)

            try:
                return await asyncio.wait_for(_do_ping(), timeout=self.timeout)
            except Exception:
                return False

    async def _probe_batch_nodes(
        self,
        ctx: PipelineContext,
        nodes: list[Any],
    ) -> set[str]:
        """Run chunked Xray batches over a list of validated node objects and return alive node_ids."""
        if not nodes:
            return set()

        alive_ids: set[str] = set()
        sem = asyncio.Semaphore(self.concurrency)
        batches = [nodes[i : i + self.batch_size] for i in range(0, len(nodes), self.batch_size)]

        for batch_idx, batch in enumerate(batches, start=1):
            config_dict, port_map = build_batch_xray_config(
                batch,
                base_socks_port=ctx.config.xray.base_socks_port,
            )
            if not port_map:
                continue

            try:
                async with XrayBatchRunner(
                    xray_binary=ctx.xray_binary,
                    config_dict=config_dict,
                    port_map=port_map,
                    startup_timeout_sec=ctx.config.xray.startup_timeout_sec,
                ):
                    node_items = list(port_map.items())
                    results = await asyncio.gather(
                        *[self._test_node_ping(sem, port, self.test_url) for _, port in node_items],
                        return_exceptions=True,
                    )
                    for (nid, _), is_alive in zip(node_items, results):
                        if is_alive is True:
                            alive_ids.add(nid)
            except Exception as err:
                logger.warning("Error running sample probe batch via Xray: %s", err)
                ctx.event_bus.publish(
                    StageDiagnostic(
                        stage_name=self.stage_name,
                        severity="error",
                        title=f"Xray Sample Batch {batch_idx}/{len(batches)} Startup Failure",
                        detail=f"Sample batch ({len(batch)} nodes) failed to launch Xray core.",
                        error=str(err),
                        target=f"ports {ctx.config.xray.base_socks_port}+",
                        affected_count=len(batch),
                    )
                )

        return alive_ids

    async def _probe_sample(
        self,
        ctx: PipelineContext,
        sample: list[NodeCandidate],
    ) -> tuple[int, set[str]]:
        """Run batched Xray probe on sampled nodes. Returns (alive_count, alive_node_ids)."""
        if not sample:
            return 0, set()

        valid_nodes = [c.node for c in sample if is_node_valid_for_xray(c.node)[0]]
        if not valid_nodes:
            return 0, set()

        alive_ids = await self._probe_batch_nodes(ctx, valid_nodes)
        return len(alive_ids), alive_ids

    def _finalize_remote_source(
        self,
        ctx: PipelineContext,
        source_url: str,
        sample: list[NodeCandidate],
        alive_ids: set[str],
        completed_sources: int,
        total_sources: int,
        alive_sampled_ids: set[str],
        dead_sampled_ids: set[str],
        total_candidates: int = 0,
        valid_sampled: int = 0,
        elapsed_ms: float | None = None,
    ) -> None:
        """Compute Wilson score, persist subrank telemetry, and publish SubrankProgress."""
        sample_alive_ids = {c.node_id for c in sample if c.node_id in alive_ids}
        alive_count = len(sample_alive_ids)
        wilson = wilson_lower_bound(alive=alive_count, total=len(sample))

        ctx.source_scores[source_url] = wilson
        alive_sampled_ids.update(sample_alive_ids)
        for c in sample:
            if c.node_id not in sample_alive_ids:
                dead_sampled_ids.add(c.node_id)

        if self.record_subrank:
            try:
                ctx.db.record_subrank_probe(
                    source_url=source_url,
                    network="all",
                    tested=len(sample),
                    alive=alive_count,
                    wilson_score=wilson,
                )
            except Exception as err:
                logger.warning("Failed to record subrank probe for %s: %s", source_url, err)

        ctx.event_bus.publish(
            SubrankProgress(
                completed=completed_sources,
                total=total_sources,
                source_url=source_url,
                alive_count=alive_count,
                sample_size=len(sample),
                wilson_score=wilson,
                is_local=False,
                total_candidates=total_candidates or len(sample),
                valid_sampled=valid_sampled or len(sample),
                elapsed_ms=elapsed_ms,
            )
        )

        logger.info(
            "Source '%s': %d/%d alive (Wilson score: %.4f)",
            source_url,
            alive_count,
            len(sample),
            wilson,
        )

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        if not ctx.candidates:
            logger.info("SourceScorerStage: no candidates to evaluate.")
            return ctx

        # Group candidates by source and deduplicate within each source independently
        grouped: dict[str, list[NodeCandidate]] = {}
        for cand in ctx.candidates:
            grouped.setdefault(cand.source_url, []).append(cand)

        for source_url in list(grouped.keys()):
            grouped[source_url] = self._dedup_candidates(grouped[source_url])

        alive_sampled_ids: set[str] = set()
        dead_sampled_ids: set[str] = set()
        total_sources = len(grouped)
        completed_sources = 0

        # Preserve compatibility when tests or subclasses override/patch _probe_sample
        probe_overridden = getattr(self._probe_sample, "__func__", None) is not SourceScorerStage._probe_sample

        if probe_overridden:
            for source_url, source_candidates in grouped.items():
                is_remote = source_url.startswith("http://") or source_url.startswith("https://")
                if not is_remote:
                    score = 1.0
                    ctx.source_scores[source_url] = score
                    completed_sources += 1
                    ctx.event_bus.publish(
                        SubrankProgress(
                            completed=completed_sources,
                            total=total_sources,
                            source_url=source_url,
                            alive_count=len(source_candidates),
                            sample_size=len(source_candidates),
                            wilson_score=score,
                            is_local=True,
                            total_candidates=len(source_candidates),
                            valid_sampled=len(source_candidates),
                        )
                    )
                    logger.info("Source '%s' (local): assigned default score %.2f", source_url, score)
                    continue

                t_src = time.perf_counter()
                sample = self._select_sample(source_candidates)
                _, alive_set = await self._probe_sample(ctx, sample)
                completed_sources += 1
                self._finalize_remote_source(
                    ctx=ctx,
                    source_url=source_url,
                    sample=sample,
                    alive_ids=alive_set,
                    completed_sources=completed_sources,
                    total_sources=total_sources,
                    alive_sampled_ids=alive_sampled_ids,
                    dead_sampled_ids=dead_sampled_ids,
                    total_candidates=len(source_candidates),
                    valid_sampled=len(sample),
                    elapsed_ms=round((time.perf_counter() - t_src) * 1000.0, 1),
                )
        else:
            # Fast global path: deduplicate probes across sources and share large Xray batches
            remote_samples: dict[str, list[NodeCandidate]] = {}
            remote_required_nids: dict[str, set[str]] = {}
            remote_totals: dict[str, int] = {}
            unique_probe_nodes: dict[str, Any] = {}
            t_global = time.perf_counter()

            for source_url, source_candidates in grouped.items():
                is_remote = source_url.startswith("http://") or source_url.startswith("https://")
                if not is_remote:
                    score = 1.0
                    ctx.source_scores[source_url] = score
                    completed_sources += 1
                    ctx.event_bus.publish(
                        SubrankProgress(
                            completed=completed_sources,
                            total=total_sources,
                            source_url=source_url,
                            alive_count=len(source_candidates),
                            sample_size=len(source_candidates),
                            wilson_score=score,
                            is_local=True,
                            total_candidates=len(source_candidates),
                            valid_sampled=len(source_candidates),
                        )
                    )
                    logger.info("Source '%s' (local): assigned default score %.2f", source_url, score)
                    continue

                sample = self._select_sample(source_candidates)
                remote_totals[source_url] = len(source_candidates)
                valid_nids: set[str] = set()
                for cand in sample:
                    if is_node_valid_for_xray(cand.node)[0]:
                        valid_nids.add(cand.node_id)
                        if cand.node_id not in unique_probe_nodes:
                            unique_probe_nodes[cand.node_id] = cand.node

                if not valid_nids:
                    completed_sources += 1
                    self._finalize_remote_source(
                        ctx=ctx,
                        source_url=source_url,
                        sample=sample,
                        alive_ids=set(),
                        completed_sources=completed_sources,
                        total_sources=total_sources,
                        alive_sampled_ids=alive_sampled_ids,
                        dead_sampled_ids=dead_sampled_ids,
                        total_candidates=len(source_candidates),
                        valid_sampled=0,
                        elapsed_ms=round((time.perf_counter() - t_global) * 1000.0, 1),
                    )
                else:
                    remote_samples[source_url] = sample
                    remote_required_nids[source_url] = valid_nids

            probe_list = list(unique_probe_nodes.values())
            probed_nids: set[str] = set()
            global_alive_ids: set[str] = set()
            finalized_sources: set[str] = set()

            for i in range(0, len(probe_list), self.batch_size):
                batch_nodes = probe_list[i : i + self.batch_size]
                batch_alive = await self._probe_batch_nodes(ctx, batch_nodes)
                global_alive_ids.update(batch_alive)
                probed_nids.update(n.node_id for n in batch_nodes)

                for source_url, req_nids in remote_required_nids.items():
                    if source_url in finalized_sources:
                        continue
                    if req_nids.issubset(probed_nids):
                        finalized_sources.add(source_url)
                        completed_sources += 1
                        self._finalize_remote_source(
                            ctx=ctx,
                            source_url=source_url,
                            sample=remote_samples[source_url],
                            alive_ids=global_alive_ids,
                            completed_sources=completed_sources,
                            total_sources=total_sources,
                            alive_sampled_ids=alive_sampled_ids,
                            dead_sampled_ids=dead_sampled_ids,
                            total_candidates=remote_totals.get(source_url, len(remote_samples[source_url])),
                            valid_sampled=len(req_nids),
                            elapsed_ms=round((time.perf_counter() - t_global) * 1000.0, 1),
                        )

        if self.drop_sampled_only and dead_sampled_ids:
            for s_url in grouped:
                grouped[s_url] = [c for c in grouped[s_url] if c.node_id not in dead_sampled_ids]

        if self.reorder_candidates:
            sorted_sources = sorted(
                grouped.keys(),
                key=lambda s: ctx.source_scores.get(s, 0.0),
                reverse=True,
            )

            source_queues: list[list[NodeCandidate]] = [list(grouped[s]) for s in sorted_sources]
            reordered: list[NodeCandidate] = []

            has_more = True
            while has_more:
                has_more = False
                for q in source_queues:
                    if q:
                        reordered.append(q.pop(0))
                        has_more = True

            ctx.candidates = reordered
        else:
            flattened: list[NodeCandidate] = []
            for s in grouped:
                flattened.extend(grouped[s])
            ctx.candidates = flattened

        logger.info(
            "SourceScorerStage finished: scored %d sources, %d candidates remaining.",
            len(grouped),
            len(ctx.candidates),
        )
        return ctx
