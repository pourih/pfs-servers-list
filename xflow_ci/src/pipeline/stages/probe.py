"""Batch ping stage: concurrent liveness and latency testing using batched Xray core instances."""
from __future__ import annotations

import asyncio
import logging
from pathlib import Path
import random
import time
from typing import Any
import httpx

from src.core.config_builder import build_batch_xray_config
from src.core.runner import XrayBatchRunner
from src.events.models import BatchProgress, NodeTested, StageDiagnostic
from src.pipeline.base import Stage, register_stage, run_xray_batches
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)


@register_stage("batch_ping")
class BatchPingStage(Stage):
    """Concurrent HTTP latency probing across Xray batches with two-pass retry and early-stop."""

    stage_name = "batch_ping"

    def __init__(
        self,
        batch_size: int = 40,
        test_url: str = "http://cp.cloudflare.com/generate_204",
        timeout_sec: float | None = None,
        concurrency: int = 30,
        target_working_nodes: int | None = None,
        stop_after_consecutive_failures: int | None = None,
        stream_output_file: str | None = None,
        shuffle: bool = False,
        two_pass: bool = False,
        retry_failed: bool = False,
        **extra_params: Any,
    ) -> None:
        super().__init__(**extra_params)
        self.batch_size = max(1, batch_size)
        self.test_url = test_url
        self.timeout = timeout_sec or extra_params.get("timeout", 4.0)
        self.concurrency = concurrency
        self.target_working_nodes = target_working_nodes
        self.stop_after_consecutive_failures = stop_after_consecutive_failures
        self.stream_output_file = stream_output_file
        self.shuffle = shuffle or extra_params.get("randomize", False)
        self.two_pass = two_pass or retry_failed

    async def _ping_node(
        self,
        sem: asyncio.Semaphore,
        port: int,
        cand: NodeCandidate | None = None,
    ) -> tuple[bool, float | None, str | None]:
        """Probe test_url through a local SOCKS5 port and return (success, latency_ms, error)."""
        async with sem:
            proxy_url = f"socks5://127.0.0.1:{port}"
            t0 = time.perf_counter()

            async def _do_ping() -> tuple[bool, float | None, str | None]:
                async with httpx.AsyncClient(
                    proxy=proxy_url,
                    verify=False,
                    timeout=httpx.Timeout(self.timeout),
                    follow_redirects=True,
                ) as client:
                    resp = await client.get(self.test_url)
                    lat = (time.perf_counter() - t0) * 1000.0
                    if resp.status_code in (200, 204):
                        return True, round(lat, 2), None
                    return False, None, f"HTTP {resp.status_code}"

            try:
                return await asyncio.wait_for(_do_ping(), timeout=self.timeout)
            except asyncio.TimeoutError:
                return False, None, f"Timeout after {self.timeout}s"
            except Exception as err:
                return False, None, str(err)

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        if not ctx.candidates:
            return ctx

        stream_fp = None
        if self.stream_output_file:
            out_path = Path(self.stream_output_file)
            if not out_path.is_absolute():
                out_path = Path(getattr(ctx.config, "base_dir", Path.cwd())) / out_path
            out_path.parent.mkdir(parents=True, exist_ok=True)
            stream_fp = open(out_path, "w", encoding="utf-8", newline="\n")

        candidates = list(ctx.candidates)
        if self.shuffle:
            random.shuffle(candidates)

        working_count = 0
        consecutive_failures = 0
        passed_candidates: list[NodeCandidate] = []
        stopped_early = False

        async def _run_pass(pool: list[NodeCandidate], pass_num: int = 1) -> list[NodeCandidate]:
            nonlocal working_count, consecutive_failures, stopped_early
            pass_passed: list[NodeCandidate] = []
            pass_idx = 0
            lock = asyncio.Lock()

            async def _record(
                cand: NodeCandidate,
                success: bool,
                lat_ms: float | None,
                err_str: str | None,
                b_idx: int,
                total_b: int,
                elapsed_ms: float | None = None,
            ) -> None:
                nonlocal working_count, consecutive_failures, pass_idx, stopped_early
                early_reason: str | None = None
                async with lock:
                    if stopped_early:
                        return
                    pass_idx += 1
                    curr_idx = pass_idx
                    if success and lat_ms is not None:
                        cand.latency_ms = lat_ms
                        cand.is_dead = False
                        cand.consecutive_zero_runs = 0
                        cand.error = None
                        working_count += 1
                        consecutive_failures = 0
                        pass_passed.append(cand)
                        if stream_fp:
                            stream_fp.write(f"{cand.node.raw_uri}\n")
                            stream_fp.flush()
                    else:
                        cand.latency_ms = None
                        cand.error = err_str
                        consecutive_failures += 1

                    try:
                        ctx.db.update_test_metrics(
                            node_id=cand.node_id,
                            latency_ms=lat_ms if success else None,
                            speed_mbps=cand.speed_mbps,
                        )
                    except Exception as db_err:
                        logger.warning("DB update error: %s", db_err)

                    if self.target_working_nodes is not None and working_count >= self.target_working_nodes:
                        stopped_early = True
                        early_reason = f"Target working nodes reached ({working_count}/{self.target_working_nodes})."
                    if self.stop_after_consecutive_failures is not None and consecutive_failures >= self.stop_after_consecutive_failures:
                        stopped_early = True
                        early_reason = f"Consecutive failure limit reached ({consecutive_failures})."

                proto = (getattr(cand.node, "protocol", "") or "").upper()
                addr = getattr(cand.node, "address", "") or ""
                port_val = getattr(cand.node, "port", 0) or 0
                ep = f"{addr}:{port_val}" if addr else ""
                ctx.event_bus.publish(NodeTested(
                    node_id=cand.node_id,
                    success=success,
                    latency_ms=lat_ms,
                    error=err_str,
                    protocol=proto,
                    endpoint=ep,
                    elapsed_ms=elapsed_ms,
                ))
                ctx.event_bus.publish(BatchProgress(
                    batch_index=b_idx,
                    total_batches=total_b,
                    current_node=curr_idx,
                    total_nodes=len(pool),
                    node_id=cand.node_id,
                    success=success,
                    latency_ms=lat_ms,
                    protocol=proto,
                    endpoint=ep,
                    source_url=cand.source_url,
                    error=err_str,
                    pass_num=pass_num,
                    elapsed_ms=elapsed_ms,
                ))
                if early_reason:
                    ctx.event_bus.publish(StageDiagnostic(
                        stage_name=self.stage_name,
                        severity="info",
                        title="Early Stop Triggered",
                        detail=early_reason,
                        affected_count=working_count,
                    ))

            async def _worker(cand: NodeCandidate, port: int, sem: asyncio.Semaphore, b_idx: int, total_b: int) -> None:
                if stopped_early:
                    return
                t_p = time.perf_counter()
                try:
                    res = await self._ping_node(sem, port, cand)
                except Exception as err:
                    res = (False, None, str(err))
                success, lat_ms, err_str = res if isinstance(res, tuple) else (False, None, None)
                await _record(cand, success, lat_ms, err_str, b_idx, total_b, round((time.perf_counter() - t_p) * 1000.0, 1))

            async def _on_err(batch: list[NodeCandidate], b_idx: int, total_b: int, err: Exception) -> None:
                for cand in batch:
                    await _record(cand, False, None, f"Batch startup failure: {err}", b_idx, total_b)

            await run_xray_batches(
                ctx,
                self.stage_name,
                pool,
                self.batch_size,
                self.concurrency,
                XrayBatchRunner,
                build_batch_xray_config,
                _worker,
                on_batch_error=_on_err,
                stop_check=lambda: stopped_early,
            )
            return pass_passed

        try:
            passed_candidates.extend(await _run_pass(candidates, pass_num=1))
            if self.two_pass and not stopped_early:
                passed_ids = {c.node_id for c in passed_candidates}
                failed = [c for c in candidates if c.node_id not in passed_ids]
                if failed:
                    ctx.event_bus.publish(StageDiagnostic(
                        stage_name=self.stage_name,
                        severity="info",
                        title="Pass 2 Second-Chance Retry",
                        detail=f"Retrying {len(failed)} candidate(s) that failed Pass 1.",
                        affected_count=len(failed),
                    ))
                    pass2 = await _run_pass(failed, pass_num=2)
                    passed_candidates.extend(pass2)
                    ctx.event_bus.publish(StageDiagnostic(
                        stage_name=self.stage_name,
                        severity="info",
                        title="Pass 2 Retry Complete",
                        detail=f"Recovered {len(pass2)} of {len(failed)} retried candidate(s).",
                        affected_count=len(pass2),
                    ))
        finally:
            if stream_fp:
                stream_fp.close()

        passed_candidates.sort(key=lambda c: c.latency_ms if c.latency_ms is not None else float("inf"))
        ctx.candidates = passed_candidates
        return ctx
