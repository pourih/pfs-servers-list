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
from src.pipeline.base import Stage, register_stage
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)


@register_stage("batch_ping")
class BatchPingStage(Stage):
    """
    Executes concurrent HTTP latency probes across candidate nodes chunked into Xray batches.
    Supports candidate shuffling, two-pass retry (delayed second chance for failed nodes),
    early stopping thresholds, and streaming output file writing.
    """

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
        """Probe single node through its SOCKS proxy port, returning (success, latency_ms, error)."""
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
                    lat_ms = (time.perf_counter() - t0) * 1000.0
                    if resp.status_code in (200, 204):
                        return True, round(lat_ms, 2), None
                    return False, None, f"HTTP {resp.status_code}"

            try:
                return await asyncio.wait_for(_do_ping(), timeout=self.timeout)
            except asyncio.TimeoutError:
                return False, None, f"Timeout after {self.timeout}s"
            except Exception as err:
                return False, None, str(err)

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        total_items = len(ctx.candidates)

        if not ctx.candidates:
            logger.info("BatchPingStage: no candidates to probe.")
            return ctx

        # Prepare stream output file if requested
        stream_fp = None
        if self.stream_output_file:
            out_p = Path(self.stream_output_file)
            if not out_p.is_absolute():
                out_p = Path(getattr(ctx.config, "base_dir", Path.cwd())) / out_p
            out_p.parent.mkdir(parents=True, exist_ok=True)
            stream_fp = open(out_p, "w", encoding="utf-8", newline="\n")

        candidates = list(ctx.candidates)
        if self.shuffle:
            random.shuffle(candidates)

        working_count = 0
        consecutive_failures = 0
        overall_node_index = 0
        passed_candidates: list[NodeCandidate] = []
        stopped_early = False

        async def _run_pass(pool: list[NodeCandidate], pass_label: str, pass_num: int = 1) -> list[NodeCandidate]:
            nonlocal working_count, consecutive_failures, overall_node_index, stopped_early
            pass_passed: list[NodeCandidate] = []
            batches = [
                pool[i : i + self.batch_size]
                for i in range(0, len(pool), self.batch_size)
            ]
            total_batches = len(batches)
            pass_node_index = 0

            for b_idx, batch in enumerate(batches, start=1):
                if stopped_early:
                    break

                config_dict, port_map = build_batch_xray_config(
                    [c.node for c in batch],
                    base_socks_port=ctx.config.xray.base_socks_port,
                )

                sem = asyncio.Semaphore(self.concurrency)
                counter_lock = asyncio.Lock()

                async def _record_result(
                    cand: NodeCandidate,
                    success: bool,
                    lat_ms: float | None,
                    err_str: str | None,
                    elapsed_ms: float | None = None,
                ) -> None:
                    nonlocal working_count, consecutive_failures, overall_node_index, pass_node_index, stopped_early
                    early_stop_reason: str | None = None
                    async with counter_lock:
                        if stopped_early:
                            return

                        overall_node_index += 1
                        pass_node_index += 1
                        curr_node_idx = pass_node_index

                        if success and lat_ms is not None:
                            cand.latency_ms = lat_ms
                            cand.is_dead = False
                            cand.consecutive_zero_runs = 0
                            cand.error = None
                            working_count += 1
                            consecutive_failures = 0
                            pass_passed.append(cand)

                            try:
                                ctx.db.update_test_metrics(
                                    node_id=cand.node_id,
                                    latency_ms=lat_ms,
                                    speed_mbps=cand.speed_mbps,
                                )
                            except Exception as db_err:
                                logger.warning("DB update error: %s", db_err)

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
                                    latency_ms=None,
                                    speed_mbps=cand.speed_mbps,
                                )
                            except Exception as db_err:
                                logger.warning("DB update error: %s", db_err)

                        # Check early stopping conditions
                        if (
                            self.target_working_nodes is not None
                            and working_count >= self.target_working_nodes
                        ):
                            logger.info(
                                "Target working nodes reached (%d). Stopping early.",
                                working_count,
                            )
                            stopped_early = True
                            early_stop_reason = f"Target working nodes reached ({working_count}/{self.target_working_nodes})."

                        if (
                            self.stop_after_consecutive_failures is not None
                            and consecutive_failures >= self.stop_after_consecutive_failures
                        ):
                            logger.info(
                                "Consecutive failure limit reached (%d). Stopping early.",
                                consecutive_failures,
                            )
                            stopped_early = True
                            early_stop_reason = f"Consecutive failure limit reached ({consecutive_failures})."

                    proto = (getattr(cand.node, "protocol", "") or "").upper()
                    addr = getattr(cand.node, "address", "") or ""
                    port_val = getattr(cand.node, "port", 0) or 0
                    endpoint = f"{addr}:{port_val}" if addr else ""

                    ctx.event_bus.publish(
                        NodeTested(
                            node_id=cand.node_id,
                            success=success,
                            latency_ms=lat_ms,
                            speed_mbps=None,
                            error=err_str,
                            protocol=proto,
                            endpoint=endpoint,
                            elapsed_ms=elapsed_ms,
                        )
                    )
                    ctx.event_bus.publish(
                        BatchProgress(
                            batch_index=b_idx,
                            total_batches=total_batches,
                            current_node=curr_node_idx,
                            total_nodes=len(pool),
                            node_id=cand.node_id,
                            success=success,
                            latency_ms=lat_ms,
                            protocol=proto,
                            endpoint=endpoint,
                            source_url=cand.source_url,
                            error=err_str,
                            pass_num=pass_num,
                            elapsed_ms=elapsed_ms,
                        )
                    )
                    if early_stop_reason:
                        ctx.event_bus.publish(
                            StageDiagnostic(
                                stage_name=self.stage_name,
                                severity="info",
                                title="Early Stop Triggered",
                                detail=early_stop_reason,
                                affected_count=working_count,
                            )
                        )

                async def _probe_ping_and_report(cand: NodeCandidate, port: int) -> None:
                    if stopped_early:
                        return

                    t_p = time.perf_counter()
                    res = None
                    try:
                        res = await self._ping_node(sem, port, cand)
                    except Exception as err:
                        res = (False, None, str(err))
                    elapsed_ms = round((time.perf_counter() - t_p) * 1000.0, 1)

                    success, lat_ms, err_str = False, None, None
                    if isinstance(res, tuple):
                        success, lat_ms, err_str = res

                    await _record_result(cand, success, lat_ms, err_str, elapsed_ms=elapsed_ms)

                try:
                    async with XrayBatchRunner(
                        xray_binary=ctx.xray_binary,
                        config_dict=config_dict,
                        port_map=port_map,
                        startup_timeout_sec=ctx.config.xray.startup_timeout_sec,
                    ):
                        tasks = [
                            _probe_ping_and_report(cand, port_map[cand.node_id])
                            for cand in batch
                            if cand.node_id in port_map
                        ]
                        await asyncio.gather(*tasks, return_exceptions=True)
                except Exception as batch_err:
                    logger.error("Batch %d failed to start Xray core: %s", b_idx, batch_err)
                    ctx.event_bus.publish(
                        StageDiagnostic(
                            stage_name=self.stage_name,
                            severity="error",
                            title=f"Xray Batch {b_idx}/{total_batches} Startup Failure",
                            detail=f"{len(batch)} candidate(s) marked failed in {pass_label}.",
                            error=str(batch_err),
                            target=f"batch_{b_idx} (ports {ctx.config.xray.base_socks_port}+, binary: {ctx.xray_binary})",
                            affected_count=len(batch),
                        )
                    )
                    for cand in batch:
                        await _record_result(cand, False, None, f"Batch startup failure: {batch_err}")

            return pass_passed

        try:
            # Pass 1: Test all nodes
            pass1_passed = await _run_pass(candidates, pass_label="Pass 1", pass_num=1)
            passed_candidates.extend(pass1_passed)

            # Pass 2: Second chance on failed nodes if two_pass is requested
            if self.two_pass and not stopped_early:
                passed_ids = {c.node_id for c in passed_candidates}
                failed_candidates = [c for c in candidates if c.node_id not in passed_ids]

                if failed_candidates:
                    logger.info(
                        "Starting Pass 2 (Second-Chance Retry) on %d failed candidates...",
                        len(failed_candidates),
                    )
                    ctx.event_bus.publish(
                        StageDiagnostic(
                            stage_name=self.stage_name,
                            severity="info",
                            title="Pass 2 Second-Chance Retry",
                            detail=f"Retrying {len(failed_candidates)} candidate(s) that failed Pass 1.",
                            affected_count=len(failed_candidates),
                        )
                    )
                    pass2_passed = await _run_pass(failed_candidates, pass_label="Pass 2 Retry", pass_num=2)
                    passed_candidates.extend(pass2_passed)
                    logger.info(
                        "Pass 2 completed: %d recovered from %d retried nodes.",
                        len(pass2_passed),
                        len(failed_candidates),
                    )
                    ctx.event_bus.publish(
                        StageDiagnostic(
                            stage_name=self.stage_name,
                            severity="info",
                            title="Pass 2 Retry Complete",
                            detail=f"Recovered {len(pass2_passed)} of {len(failed_candidates)} retried candidate(s).",
                            affected_count=len(pass2_passed),
                        )
                    )

        finally:
            if stream_fp:
                stream_fp.close()

        # Sort surviving candidates by latency ascending
        passed_candidates.sort(
            key=lambda c: c.latency_ms if c.latency_ms is not None else float("inf")
        )
        ctx.candidates = passed_candidates

        failed_count = total_items - len(passed_candidates)
        logger.info(
            "BatchPingStage completed: %d passed, %d failed.",
            len(passed_candidates),
            failed_count,
        )
        return ctx
