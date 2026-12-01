"""Physics diagnostic stage: multi-pass telemetry and effective throughput calculation."""
from __future__ import annotations

import asyncio
import logging
import random
import time
from typing import Any
import httpx

from src.core.config_builder import build_batch_xray_config
from src.core.runner import XrayBatchRunner
from src.events.models import DiagnosticProgress, StageDiagnostic
from src.pipeline.base import Stage, register_stage
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)


def calculate_effective_speed(
    reliability: float,
    mean_latency_ms: float,
    mean_speed_mbps: float,
    payload_mb: float = 2.0,
) -> float:
    """
    Compute physics-based effective bandwidth:
      E = R * D / (L + D/S) [MB/s], then converted to Mbps.
    Where:
      R = reliability factor in [0.0, 1.0]
      D = payload size in Megabytes
      L = round-trip latency in seconds (latency_ms / 1000.0)
      S = raw bandwidth in MB/s (speed_mbps / 8.0)
    """
    if reliability <= 0.0 or mean_speed_mbps <= 0.0:
        return 0.0

    L_sec = max(0.001, mean_latency_ms / 1000.0)
    S_MBps = max(0.0001, mean_speed_mbps / 8.0)
    transfer_time_sec = L_sec + (payload_mb / S_MBps)

    effective_MBps = reliability * (payload_mb / transfer_time_sec)
    return round(effective_MBps * 8.0, 3)


@register_stage("physics_diagnostic")
class PhysicsDiagnosticStage(Stage):
    """
    Performs N-pass diagnostic sweeps against candidate nodes.
    Shuffles execution order each pass to eliminate systemic time bias.
    Measures latency and streaming download, records probe telemetry,
    and ranks candidates strictly by physics-based effective throughput.
    """

    stage_name = "physics_diagnostic"

    def __init__(
        self,
        passes: int = 3,
        batch_size: int = 40,
        concurrency: int = 15,
        test_url: str = "http://cp.cloudflare.com/generate_204",
        payload_url: str = "https://speed.cloudflare.com/__down?bytes=2000000",
        payload_mb: float | None = None,
        reference_file_mb: float | None = None,
        ping_timeout: float = 3.0,
        download_timeout: float | None = None,
        timeout_sec: float | None = None,
        filter_dead: bool = True,
        **extra_params: Any,
    ) -> None:
        super().__init__(**extra_params)
        self.passes = max(1, passes)
        self.batch_size = max(1, batch_size)
        self.concurrency = concurrency
        self.test_url = test_url
        self.payload_url = payload_url
        self.payload_mb = (
            payload_mb
            if payload_mb is not None
            else (reference_file_mb if reference_file_mb is not None else 2.0)
        )
        self.ping_timeout = ping_timeout
        self.download_timeout = (
            download_timeout
            if download_timeout is not None
            else (timeout_sec if timeout_sec is not None else 10.0)
        )
        self.filter_dead = filter_dead

    async def _probe_single_pass(
        self,
        sem: asyncio.Semaphore,
        port: int,
    ) -> tuple[bool, float | None, float | None]:
        """Perform latency probe followed by speed download through proxy."""
        async with sem:
            proxy_url = f"socks5://127.0.0.1:{port}"
            lat_ms: float | None = None
            speed_mbps: float | None = None

            # 1. Ping probe with hard deadline
            t0 = time.perf_counter()
            async def _do_ping() -> bool:
                async with httpx.AsyncClient(
                    proxy=proxy_url,
                    timeout=httpx.Timeout(self.ping_timeout),
                    verify=False,
                    follow_redirects=True,
                ) as client:
                    resp = await client.get(self.test_url)
                    return resp.status_code in (200, 204)

            try:
                ping_ok = await asyncio.wait_for(_do_ping(), timeout=self.ping_timeout)
                if not ping_ok:
                    return False, None, None
                lat_ms = (time.perf_counter() - t0) * 1000.0
            except Exception:
                return False, None, None

            # 2. Download speed probe with chunk streaming and hard deadline
            t1 = time.perf_counter()
            total_bytes = 0

            async def _stream_download() -> float | None:
                nonlocal total_bytes
                async with httpx.AsyncClient(
                    proxy=proxy_url,
                    timeout=httpx.Timeout(self.download_timeout),
                    verify=False,
                    follow_redirects=True,
                ) as client:
                    async with client.stream("GET", self.payload_url) as resp:
                        if resp.status_code != 200:
                            return None
                        async for chunk in resp.aiter_bytes(chunk_size=16384):
                            total_bytes += len(chunk)
                elapsed = max(0.001, time.perf_counter() - t1)
                if total_bytes > 0:
                    return round((total_bytes * 8.0) / (elapsed * 1_000_000.0), 3)
                return None

            try:
                speed_mbps = await asyncio.wait_for(_stream_download(), timeout=self.download_timeout)
            except asyncio.TimeoutError:
                # Compute throughput from partial bytes received within deadline
                elapsed = max(0.001, time.perf_counter() - t1)
                if total_bytes > 0:
                    speed_mbps = round((total_bytes * 8.0) / (elapsed * 1_000_000.0), 3)
                else:
                    return False, lat_ms, None
            except Exception:
                return False, lat_ms, None

            if speed_mbps is None or speed_mbps <= 0.0:
                return False, lat_ms, None

            return True, round(lat_ms, 2), round(speed_mbps, 3)

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        if not ctx.candidates:
            logger.info("PhysicsDiagnosticStage: no candidates to diagnose.")
            return ctx

        # Clear any prior probe runs on candidates
        for c in ctx.candidates:
            c.probe_runs = []

        for p_idx in range(1, self.passes + 1):
            logger.info("--- Starting Physics Diagnostic Sweep %d/%d ---", p_idx, self.passes)
            ctx.event_bus.publish(
                StageDiagnostic(
                    stage_name=self.stage_name,
                    severity="info",
                    title=f"Diagnostic Sweep {p_idx}/{self.passes}",
                    detail=f"Shuffled {len(ctx.candidates)} candidate(s) across {self.payload_mb:.1f} MB reference payload.",
                    affected_count=len(ctx.candidates),
                )
            )

            # Randomize candidate evaluation sequence to eliminate order bias
            shuffled = list(ctx.candidates)
            random.shuffle(shuffled)

            batches = [
                shuffled[i : i + self.batch_size]
                for i in range(0, len(shuffled), self.batch_size)
            ]
            sem = asyncio.Semaphore(self.concurrency)
            pass_completed = 0

            for batch in batches:
                config_dict, port_map = build_batch_xray_config(
                    [c.node for c in batch],
                    base_socks_port=ctx.config.xray.base_socks_port,
                )

                async with XrayBatchRunner(
                    xray_binary=ctx.xray_binary,
                    config_dict=config_dict,
                    port_map=port_map,
                    startup_timeout_sec=ctx.config.xray.startup_timeout_sec,
                ):
                    tasks = []
                    for cand in batch:
                        port = port_map.get(cand.node_id)
                        if port:
                            tasks.append((cand, self._probe_single_pass(sem, port)))

                    results = await asyncio.gather(*[t[1] for t in tasks], return_exceptions=True)

                    for (cand, _), res in zip(tasks, results):
                        pass_completed += 1
                        success = False
                        lat: float | None = None
                        spd: float | None = None
                        err_msg: str | None = None
                        if isinstance(res, tuple):
                            success, lat, spd = res
                            if not success:
                                err_msg = "Ping or download sweep failed"
                        elif isinstance(res, Exception):
                            err_msg = str(res)

                        cand.probe_runs.append(
                            {
                                "pass": p_idx,
                                "success": success,
                                "latency_ms": lat,
                                "speed_mbps": spd,
                            }
                        )
                        proto = (getattr(cand.node, "protocol", "") or "").upper()
                        addr = getattr(cand.node, "address", "") or ""
                        port_val = getattr(cand.node, "port", 0) or 0
                        endpoint = f"{addr}:{port_val}" if addr else ""
                        ctx.event_bus.publish(
                            DiagnosticProgress(
                                pass_num=p_idx,
                                total_passes=self.passes,
                                completed=pass_completed,
                                total=len(shuffled),
                                node_id=cand.node_id,
                                protocol=proto,
                                endpoint=endpoint,
                                success=success,
                                latency_ms=lat,
                                speed_mbps=spd,
                                error=err_msg,
                            )
                        )

        # Calculate metrics and effective speeds
        surviving: list[NodeCandidate] = []
        with ctx.db._get_connection() as conn:
            for cand in ctx.candidates:
                passes_ok = [r for r in cand.probe_runs if r.get("success")]
                total_sweeps = len(cand.probe_runs) or self.passes
                reliability = len(passes_ok) / total_sweeps
                cand.reliability_factor = round(reliability, 3)

                if passes_ok:
                    mean_lat = sum(float(r["latency_ms"]) for r in passes_ok) / len(passes_ok)
                    mean_spd = sum(float(r["speed_mbps"]) for r in passes_ok if r["speed_mbps"]) / len(passes_ok)
                    cand.latency_ms = round(mean_lat, 2)
                    cand.speed_mbps = round(mean_spd, 3)
                    cand.effective_speed_mbps = calculate_effective_speed(
                        reliability=reliability,
                        mean_latency_ms=mean_lat,
                        mean_speed_mbps=mean_spd,
                        payload_mb=self.payload_mb,
                    )
                else:
                    cand.effective_speed_mbps = 0.0

                # Persist to database
                conn.execute(
                    """
                    UPDATE nodes
                    SET http_latency_ms = ?,
                        last_speed_mbps = ?,
                        effective_speed_mbps = ?,
                        last_tested_at = ?
                    WHERE node_id = ?;
                    """,
                    (cand.latency_ms, cand.speed_mbps, cand.effective_speed_mbps, time.time(), cand.node_id),
                )

                if self.filter_dead and cand.reliability_factor <= 0.0:
                    cand.is_dead = True
                    continue

                surviving.append(cand)

        # Sort surviving candidates strictly by effective throughput descending
        surviving.sort(key=lambda c: c.effective_speed_mbps or 0.0, reverse=True)
        ctx.candidates = surviving

        logger.info(
            "PhysicsDiagnosticStage completed: %d candidates diagnosed, %d retained.",
            len(ctx.candidates),
            len(surviving),
        )
        return ctx
