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
from src.pipeline.base import Stage, register_stage, run_xray_batches
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)


def calculate_effective_speed(
    reliability: float,
    mean_latency_ms: float,
    mean_speed_mbps: float,
    payload_mb: float = 2.0,
) -> float:
    """Compute E = R * D / (L + D/S) converted to Mbps."""
    if reliability <= 0.0 or mean_speed_mbps <= 0.0:
        return 0.0
    latency_sec = max(0.001, mean_latency_ms / 1000.0)
    speed_mb_per_sec = max(0.0001, mean_speed_mbps / 8.0)
    return round(reliability * (payload_mb / (latency_sec + payload_mb / speed_mb_per_sec)) * 8.0, 3)


@register_stage("physics_diagnostic")
class PhysicsDiagnosticStage(Stage):
    """Performs N-pass diagnostic sweeps and ranks candidates by physics-based effective throughput."""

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
        """Run one latency + payload download sweep through a local SOCKS5 port."""
        async with sem:
            proxy_url = f"socks5://127.0.0.1:{port}"
            t0 = time.perf_counter()
            try:
                async def _ping() -> bool:
                    async with httpx.AsyncClient(
                        proxy=proxy_url,
                        timeout=httpx.Timeout(self.ping_timeout),
                        verify=False,
                        follow_redirects=True,
                    ) as client:
                        return (await client.get(self.test_url)).status_code in (200, 204)

                if not await asyncio.wait_for(_ping(), timeout=self.ping_timeout):
                    return False, None, None
                lat_ms = (time.perf_counter() - t0) * 1000.0
            except Exception:
                return False, None, None

            t1 = time.perf_counter()
            total_bytes = 0

            async def _dl() -> float | None:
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
                return round((total_bytes * 8.0) / (elapsed * 1_000_000.0), 3) if total_bytes > 0 else None

            try:
                spd = await asyncio.wait_for(_dl(), timeout=self.download_timeout)
            except asyncio.TimeoutError:
                elapsed = max(0.001, time.perf_counter() - t1)
                if total_bytes <= 0:
                    return False, lat_ms, None
                spd = round((total_bytes * 8.0) / (elapsed * 1_000_000.0), 3)
            except Exception:
                return False, lat_ms, None

            if spd is not None and spd > 0.0:
                return True, round(lat_ms, 2), round(spd, 3)
            return False, lat_ms, None

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        if not ctx.candidates:
            return ctx
        for cand in ctx.candidates:
            cand.probe_runs = []

        for p_idx in range(1, self.passes + 1):
            ctx.event_bus.publish(StageDiagnostic(
                stage_name=self.stage_name,
                severity="info",
                title=f"Diagnostic Sweep {p_idx}/{self.passes}",
                detail=f"Shuffled {len(ctx.candidates)} candidate(s) across {self.payload_mb:.1f} MB reference payload.",
                affected_count=len(ctx.candidates),
            ))
            shuffled = list(ctx.candidates)
            random.shuffle(shuffled)
            pass_completed = 0
            lock = asyncio.Lock()

            async def _worker(cand: NodeCandidate, port: int, sem: asyncio.Semaphore, b_idx: int, total_b: int) -> None:
                nonlocal pass_completed
                success, lat, spd, err_msg = False, None, None, None
                try:
                    success, lat, spd = await self._probe_single_pass(sem, port)
                    if not success:
                        err_msg = "Ping or download sweep failed"
                except Exception as err:
                    err_msg = str(err)

                cand.probe_runs.append({"pass": p_idx, "success": success, "latency_ms": lat, "speed_mbps": spd})
                async with lock:
                    pass_completed += 1
                    curr_c = pass_completed
                proto = (getattr(cand.node, "protocol", "") or "").upper()
                addr = getattr(cand.node, "address", "") or ""
                port_val = getattr(cand.node, "port", 0) or 0
                ctx.event_bus.publish(DiagnosticProgress(
                    pass_num=p_idx,
                    total_passes=self.passes,
                    completed=curr_c,
                    total=len(shuffled),
                    node_id=cand.node_id,
                    protocol=proto,
                    endpoint=f"{addr}:{port_val}" if addr else "",
                    success=success,
                    latency_ms=lat,
                    speed_mbps=spd,
                    error=err_msg,
                ))

            await run_xray_batches(
                ctx,
                self.stage_name,
                shuffled,
                self.batch_size,
                self.concurrency,
                XrayBatchRunner,
                build_batch_xray_config,
                _worker,
            )

        surviving: list[NodeCandidate] = []
        with ctx.db._get_connection() as conn:
            for cand in ctx.candidates:
                passes_ok = [r for r in cand.probe_runs if r.get("success")]
                rel = len(passes_ok) / (len(cand.probe_runs) or self.passes)
                cand.reliability_factor = round(rel, 3)
                if passes_ok:
                    mean_lat = sum(float(r["latency_ms"]) for r in passes_ok) / len(passes_ok)
                    mean_spd = sum(float(r["speed_mbps"]) for r in passes_ok if r["speed_mbps"]) / len(passes_ok)
                    cand.latency_ms = round(mean_lat, 2)
                    cand.speed_mbps = round(mean_spd, 3)
                    cand.effective_speed_mbps = calculate_effective_speed(
                        rel,
                        mean_lat,
                        mean_spd,
                        payload_mb=self.payload_mb,
                    )
                else:
                    cand.effective_speed_mbps = 0.0

                conn.execute(
                    "UPDATE nodes SET http_latency_ms = ?, last_speed_mbps = ?, effective_speed_mbps = ?, last_tested_at = ? WHERE node_id = ?;",
                    (cand.latency_ms, cand.speed_mbps, cand.effective_speed_mbps, time.time(), cand.node_id),
                )
                if self.filter_dead and cand.reliability_factor <= 0.0:
                    cand.is_dead = True
                    continue
                surviving.append(cand)

        surviving.sort(key=lambda c: c.effective_speed_mbps or 0.0, reverse=True)
        ctx.candidates = surviving
        return ctx
