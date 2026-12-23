"""Speed tournament stage: iterative elimination tournament and rolling-window point scoring."""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Any
import httpx

from src.core.config_builder import build_batch_xray_config
from src.core.runner import XrayBatchRunner
from src.events.models import RoundProgress, StageDiagnostic
from src.pipeline.base import Stage, register_stage, run_xray_batches
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)


@register_stage("speed_tournament")
class SpeedTournamentStage(Stage):
    """Multi-round elimination speed tournament with rolling-window scoring and 3-strike dead pruning."""

    stage_name = "speed_tournament"

    def __init__(
        self,
        batch_size: int = 40,
        concurrency: int = 15,
        payload_url: str = "https://speed.cloudflare.com/__down?bytes=2000000",
        speed_threshold_mbps: float | None = None,
        min_speed_mbps: float | None = None,
        max_rounds: int = 10,
        elimination_divisor: int = 3,
        download_timeout_sec: float | None = None,
        timeout_sec: float | None = None,
        points_per_win: int | None = None,
        points_per_round: int | None = None,
        rolling_window_days: int = 14,
        max_strikes: int = 3,
        reset_scores: bool = False,
        **extra_params: Any,
    ) -> None:
        super().__init__(**extra_params)
        self.batch_size = max(1, batch_size)
        self.concurrency = concurrency
        self.payload_url = payload_url
        self.speed_threshold_mbps = (
            speed_threshold_mbps
            if speed_threshold_mbps is not None
            else (min_speed_mbps if min_speed_mbps is not None else 1.5)
        )
        self.max_rounds = max_rounds
        self.elimination_divisor = max(2, elimination_divisor)
        self.download_timeout_sec = (
            download_timeout_sec
            if download_timeout_sec is not None
            else (timeout_sec if timeout_sec is not None else 12.0)
        )
        self.points_per_win = (
            points_per_win
            if points_per_win is not None
            else (points_per_round if points_per_round is not None else 1)
        )
        self.rolling_window_days = max(0, int(rolling_window_days))
        self.max_strikes = max_strikes
        self.reset_scores = reset_scores

    async def _test_node_speed_detailed(
        self,
        sem: asyncio.Semaphore,
        port: int,
    ) -> tuple[float | None, int | None, float | None, bool, str | None]:
        """Measure download speed via SOCKS5 and return (mbps, bytes, elapsed_ms, partial_timeout, err)."""
        if getattr(self._test_node_speed, "__func__", None) is not SpeedTournamentStage._test_node_speed:
            t0 = time.perf_counter()
            spd = await self._test_node_speed(sem, port)
            return spd, None, round((time.perf_counter() - t0) * 1000.0, 1), False, (None if spd is not None else "No speed measured")

        async with sem:
            t0 = time.perf_counter()
            total_bytes = 0
            http_err: str | None = None

            async def _stream_download() -> float | None:
                nonlocal total_bytes, http_err
                async with httpx.AsyncClient(
                    proxy=f"socks5://127.0.0.1:{port}",
                    timeout=httpx.Timeout(self.download_timeout_sec),
                    verify=False,
                    follow_redirects=True,
                ) as client:
                    async with client.stream("GET", self.payload_url) as resp:
                        if resp.status_code != 200:
                            http_err = f"HTTP {resp.status_code}"
                            return None
                        async for chunk in resp.aiter_bytes(chunk_size=16384):
                            total_bytes += len(chunk)
                elapsed = max(0.001, time.perf_counter() - t0)
                if total_bytes > 0:
                    return round((total_bytes * 8.0) / (elapsed * 1_000_000.0), 3)
                http_err = "Empty payload (0 bytes)"
                return None

            try:
                spd = await asyncio.wait_for(_stream_download(), timeout=self.download_timeout_sec)
                return spd, total_bytes, round((time.perf_counter() - t0) * 1000.0, 1), False, http_err
            except asyncio.TimeoutError:
                elapsed = max(0.001, time.perf_counter() - t0)
                if total_bytes > 0:
                    return (
                        round((total_bytes * 8.0) / (elapsed * 1_000_000.0), 3),
                        total_bytes,
                        round(elapsed * 1000.0, 1),
                        True,
                        None,
                    )
                return None, 0, round(elapsed * 1000.0, 1), True, f"Timeout after {self.download_timeout_sec}s (0 bytes)"
            except Exception as err:
                return None, total_bytes or None, round((time.perf_counter() - t0) * 1000.0, 1), False, str(err)

    async def _test_node_speed(self, sem: asyncio.Semaphore, port: int) -> float | None:
        return (await self._test_node_speed_detailed(sem, port))[0]

    async def _run_round(self, ctx: PipelineContext, round_num: int, pool: list[NodeCandidate]) -> None:
        completed = 0
        lock = asyncio.Lock()

        async def _worker(cand: NodeCandidate, port: int, sem: asyncio.Semaphore, b_idx: int, total_b: int) -> None:
            nonlocal completed
            spd, dl_bytes, el_ms, p_to, err_str = await self._test_node_speed_detailed(sem, port)
            cand.speed_mbps = spd
            passed = spd is not None and spd >= self.speed_threshold_mbps
            async with lock:
                completed += 1
                curr_c = completed
            proto = (getattr(cand.node, "protocol", "") or "").upper()
            addr = getattr(cand.node, "address", "") or ""
            port_val = getattr(cand.node, "port", 0) or 0
            ctx.event_bus.publish(RoundProgress(
                round_num=round_num,
                completed=curr_c,
                total=len(pool),
                node_id=cand.node_id,
                speed_mbps=spd,
                passed=passed,
                protocol=proto,
                endpoint=f"{addr}:{port_val}" if addr else "",
                threshold_mbps=self.speed_threshold_mbps,
                bytes_downloaded=dl_bytes,
                elapsed_ms=el_ms,
                partial_timeout=p_to,
                error=err_str,
                points_awarded=self.points_per_win if passed else 0,
            ))

        async def _on_err(batch: list[NodeCandidate], b_idx: int, total_b: int, err: Exception) -> None:
            nonlocal completed
            for cand in batch:
                cand.speed_mbps = None
                async with lock:
                    completed += 1
                    curr_c = completed
                ctx.event_bus.publish(RoundProgress(
                    round_num=round_num,
                    completed=curr_c,
                    total=len(pool),
                    node_id=cand.node_id,
                    speed_mbps=None,
                    passed=False,
                    threshold_mbps=self.speed_threshold_mbps,
                    error=f"Batch startup failure: {err}",
                ))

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
        )

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        if not ctx.candidates:
            return ctx
        window = self.rolling_window_days if self.rolling_window_days > 0 else None
        if self.reset_scores:
            ctx.db.reset_alive_node_scores([c.node_id for c in ctx.candidates])
            for c in ctx.candidates:
                c.cumulative_score = 0
        elif window is not None:
            try:
                ctx.db.prune_old_score_history(window)
                for c in ctx.candidates:
                    c.cumulative_score = ctx.db.get_rolling_score(c.node_id, window)
            except Exception as err:
                logger.warning("Failed to refresh rolling scores: %s", err)

        pool = list(ctx.candidates)
        eliminated_tiers: list[list[NodeCandidate]] = []
        failed_in_round1: list[NodeCandidate] = []
        round_num = 1

        while len(pool) > 1 and round_num <= self.max_rounds:
            await self._run_round(ctx, round_num, pool)
            passed = [c for c in pool if c.speed_mbps is not None and c.speed_mbps >= self.speed_threshold_mbps]
            failed = [c for c in pool if c not in passed]

            if round_num == 1:
                failed_in_round1 = failed
                for c in failed:
                    c.is_dead = ctx.db.record_strike(c.node_id, max_strikes=self.max_strikes)
                for c in passed:
                    ctx.db.reset_strikes(c.node_id)

            for c in passed:
                try:
                    c.cumulative_score = ctx.db.increment_node_score(
                        node_id=c.node_id,
                        points=self.points_per_win,
                        reason=f"tournament_r{round_num}",
                        window_days=window,
                    )
                except Exception as err:
                    c.cumulative_score += self.points_per_win
                    logger.warning("Failed to increment score for %s: %s", c.node_id, err)

            if not passed:
                break
            if len(passed) == 1:
                pool = passed
                break

            passed.sort(key=lambda c: c.speed_mbps or 0.0, reverse=True)
            elim_count = max(1, len(passed) // self.elimination_divisor)
            if len(passed) - elim_count < 1:
                elim_count = len(passed) - 1
            eliminated_tiers.append(passed[-elim_count:])
            pool = passed[:-elim_count]
            round_num += 1

        if len(pool) == 1:
            winner = pool[0]
            try:
                winner.cumulative_score = ctx.db.increment_node_score(
                    node_id=winner.node_id,
                    points=self.points_per_win,
                    reason="tournament_winner",
                    window_days=window,
                )
            except Exception as err:
                winner.cumulative_score += self.points_per_win
                logger.warning("Failed to increment winner bonus: %s", err)

        ordered: list[NodeCandidate] = list(pool)
        for tier in reversed(eliminated_tiers):
            ordered.extend(tier)
        ordered.extend(failed_in_round1)
        seen_ids = {c.node_id for c in ordered}
        ordered.extend(c for c in ctx.candidates if c.node_id not in seen_ids)

        alive_ordered = [c for c in ordered if not c.is_dead]
        dead_cnt = len(ordered) - len(alive_ordered)
        if dead_cnt > 0:
            ctx.event_bus.publish(StageDiagnostic(
                stage_name=self.stage_name,
                severity="warning",
                title="3-Strike Dead Pruning",
                detail=f"Pruned {dead_cnt} node(s) reaching >= {self.max_strikes} consecutive Round 1 failures.",
                affected_count=dead_cnt,
            ))

        with ctx.db._get_connection() as conn:
            for rank, cand in enumerate(alive_ordered, 1):
                cand.tournament_rank = rank
                conn.execute("UPDATE nodes SET current_tournament_rank = ? WHERE node_id = ?", (rank, cand.node_id))

        ctx.candidates = sorted(
            alive_ordered,
            key=lambda c: (
                "proxy" in c.hygiene_warnings or "unverified" in c.hygiene_warnings,
                -(c.cumulative_score or 0),
                c.tournament_rank or 999999,
            ),
        )
        return ctx
