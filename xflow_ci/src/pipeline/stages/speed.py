"""Speed tournament stage: iterative elimination tournament and cumulative point scoring."""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Any
import httpx

from src.core.config_builder import build_batch_xray_config
from src.core.runner import XrayBatchRunner
from src.events.models import RoundProgress, StageDiagnostic
from src.pipeline.base import Stage, register_stage
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)


@register_stage("speed_tournament")
class SpeedTournamentStage(Stage):
    """
    Executes an iterative multi-round speed tournament across candidate nodes:
    - Measures download throughput (Mbps) against a payload URL
    - Eliminates the bottom third of passing nodes each round
    - Awards cumulative points (+1) for passing rounds
    - Tracks 3-strike dead status on Round 1 failures
    - Flattens tiers into definitive tournament ranks
    """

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
            else (min_speed_mbps if min_speed_mbps is not None else 0.1)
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
        self.max_strikes = max_strikes
        self.reset_scores = reset_scores

    async def _test_node_speed_detailed(
        self,
        sem: asyncio.Semaphore,
        port: int,
    ) -> tuple[float | None, int | None, float | None, bool, str | None]:
        """Download payload and return (speed_mbps, bytes_downloaded, elapsed_ms, partial_timeout, error)."""
        if getattr(self._test_node_speed, "__func__", None) is not SpeedTournamentStage._test_node_speed:
            t0 = time.perf_counter()
            spd = await self._test_node_speed(sem, port)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            return spd, None, elapsed_ms, False, (None if spd is not None else "No speed measured")

        async with sem:
            proxy_url = f"socks5://127.0.0.1:{port}"
            t0 = time.perf_counter()
            total_bytes = 0
            http_err: str | None = None

            async def _stream_download() -> float | None:
                nonlocal total_bytes, http_err
                async with httpx.AsyncClient(
                    proxy=proxy_url,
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
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                return spd, total_bytes, elapsed_ms, False, http_err
            except asyncio.TimeoutError:
                elapsed = max(0.001, time.perf_counter() - t0)
                elapsed_ms = round(elapsed * 1000.0, 1)
                if total_bytes > 0:
                    mbps = round((total_bytes * 8.0) / (elapsed * 1_000_000.0), 3)
                    logger.debug(
                        "Speed test on port %d reached timeout with partial bytes (%d bytes, %.2f Mbps)",
                        port,
                        total_bytes,
                        mbps,
                    )
                    return mbps, total_bytes, elapsed_ms, True, None
                return None, 0, elapsed_ms, True, f"Timeout after {self.download_timeout_sec}s (0 bytes)"
            except Exception as err:
                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                logger.debug("Download error on port %d: %s", port, err)
                return None, total_bytes or None, elapsed_ms, False, str(err)

    async def _test_node_speed(
        self,
        sem: asyncio.Semaphore,
        port: int,
    ) -> float | None:
        """Download payload through node SOCKS proxy and compute throughput in Mbps with a hard deadline."""
        spd, _, _, _, _ = await self._test_node_speed_detailed(sem, port)
        return spd

    async def _run_round(
        self,
        ctx: PipelineContext,
        round_num: int,
        pool: list[NodeCandidate],
    ) -> None:
        """Test download throughput for all nodes in the round pool in batches."""
        batches = [
            pool[i : i + self.batch_size]
            for i in range(0, len(pool), self.batch_size)
        ]
        sem = asyncio.Semaphore(self.concurrency)
        completed_count = 0
        counter_lock = asyncio.Lock()

        total_batches = len(batches)
        for batch_idx, batch in enumerate(batches, start=1):
            config_dict, port_map = build_batch_xray_config(
                [c.node for c in batch],
                base_socks_port=ctx.config.xray.base_socks_port,
            )

            try:
                async with XrayBatchRunner(
                    xray_binary=ctx.xray_binary,
                    config_dict=config_dict,
                    port_map=port_map,
                    startup_timeout_sec=ctx.config.xray.startup_timeout_sec,
                ):
                    async def _probe_node_and_report(cand: NodeCandidate, port: int) -> None:
                        nonlocal completed_count
                        speed_res = None
                        bytes_dl: int | None = None
                        elapsed_ms: float | None = None
                        partial_timeout = False
                        err_msg: str | None = None
                        try:
                            if getattr(self._test_node_speed, "__func__", None) is not SpeedTournamentStage._test_node_speed:
                                t0 = time.perf_counter()
                                speed_res = await self._test_node_speed(sem, port)
                                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                            else:
                                speed_res, bytes_dl, elapsed_ms, partial_timeout, err_msg = await self._test_node_speed_detailed(sem, port)
                        except Exception as err:
                            err_msg = str(err)
                            logger.debug("Speed test exception for %s: %s", cand.node_id, err)

                        speed: float | None = None
                        if isinstance(speed_res, (int, float)):
                            speed = float(speed_res)

                        cand.speed_mbps = speed
                        passed = speed is not None and speed >= self.speed_threshold_mbps
                        if not passed and err_msg is None:
                            if speed is None:
                                err_msg = "No download throughput measured"
                            else:
                                err_msg = f"Below threshold ({speed:.2f} < {self.speed_threshold_mbps:.2f} Mbps)"

                        try:
                            ctx.db.update_test_metrics(
                                node_id=cand.node_id,
                                latency_ms=cand.latency_ms,
                                speed_mbps=speed,
                            )
                        except Exception as err:
                            logger.warning("DB update error: %s", err)

                        async with counter_lock:
                            completed_count += 1
                            curr_completed = completed_count

                        proto = (getattr(cand.node, "protocol", "") or "").upper()
                        addr = getattr(cand.node, "address", "") or ""
                        port_val = getattr(cand.node, "port", 0) or 0
                        endpoint = f"{addr}:{port_val}" if addr else ""

                        ctx.event_bus.publish(
                            RoundProgress(
                                round_num=round_num,
                                completed=curr_completed,
                                total=len(pool),
                                node_id=cand.node_id,
                                speed_mbps=speed,
                                passed=passed,
                                protocol=proto,
                                endpoint=endpoint,
                                threshold_mbps=self.speed_threshold_mbps,
                                bytes_downloaded=bytes_dl,
                                elapsed_ms=elapsed_ms,
                                partial_timeout=partial_timeout,
                                error=err_msg,
                                strikes=cand.consecutive_zero_runs,
                                is_dead=cand.is_dead,
                                points_awarded=(self.points_per_win if passed else 0),
                            )
                        )

                    probe_coros = [
                        _probe_node_and_report(cand, port_map[cand.node_id])
                        for cand in batch
                        if cand.node_id in port_map
                    ]
                    await asyncio.gather(*probe_coros, return_exceptions=True)
            except Exception as batch_err:
                logger.error("Speed batch failed to launch Xray core: %s", batch_err)
                ctx.event_bus.publish(
                    StageDiagnostic(
                        stage_name=self.stage_name,
                        severity="error",
                        title=f"Xray Batch {batch_idx}/{total_batches} Startup Failure (Round {round_num})",
                        detail=f"Speed batch ({len(batch)} nodes) failed to start Xray core.",
                        error=str(batch_err),
                        target=f"batch_{batch_idx} (ports {ctx.config.xray.base_socks_port}+, binary: {ctx.xray_binary})",
                        affected_count=len(batch),
                    )
                )
                for cand in batch:
                    cand.speed_mbps = None
                    async with counter_lock:
                        completed_count += 1
                        curr_completed = completed_count
                    ctx.event_bus.publish(
                        RoundProgress(
                            round_num=round_num,
                            completed=curr_completed,
                            total=len(pool),
                            node_id=cand.node_id,
                            speed_mbps=None,
                            passed=False,
                            threshold_mbps=self.speed_threshold_mbps,
                            error=f"Batch startup failure: {batch_err}",
                        )
                    )

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        if not ctx.candidates:
            logger.info("SpeedTournamentStage: no candidates for tournament.")
            return ctx

        if self.reset_scores:
            cand_ids = [c.node_id for c in ctx.candidates]
            affected = ctx.db.reset_alive_node_scores(cand_ids)
            for c in ctx.candidates:
                c.cumulative_score = 0
            logger.info("Reset scores to 0 for %d alive candidate(s) before tournament.", affected)

        pool = list(ctx.candidates)
        eliminated_tiers: list[list[NodeCandidate]] = []
        failed_in_round1: list[NodeCandidate] = []

        round_num = 1
        while len(pool) > 1 and round_num <= self.max_rounds:
            logger.info(
                "--- Starting Speed Tournament Round %d (%d nodes) ---",
                round_num,
                len(pool),
            )
            await self._run_round(ctx, round_num, pool)

            passed: list[NodeCandidate] = []
            failed: list[NodeCandidate] = []

            for c in pool:
                if c.speed_mbps is not None and c.speed_mbps >= self.speed_threshold_mbps:
                    passed.append(c)
                else:
                    failed.append(c)

            # Round 1 failure & strike handling
            if round_num == 1:
                failed_in_round1 = failed
                for c in failed:
                    is_dead = ctx.db.record_strike(c.node_id, max_strikes=self.max_strikes)
                    c.is_dead = is_dead
                for c in passed:
                    ctx.db.reset_strikes(c.node_id)

            # Award points to all passed candidates
            for c in passed:
                c.cumulative_score += self.points_per_win
                try:
                    ctx.db.increment_node_score(
                        node_id=c.node_id,
                        points=self.points_per_win,
                        reason=f"tournament_r{round_num}",
                    )
                except Exception as err:
                    logger.warning("Failed to increment score for %s: %s", c.node_id, err)

            logger.info(
                "Round %d complete: %d passed, %d failed.",
                round_num,
                len(passed),
                len(failed),
            )

            if not passed:
                logger.warning("All nodes in round %d failed speed check.", round_num)
                break

            if len(passed) == 1:
                pool = passed
                break

            # Sort passing nodes descending by measured speed
            passed.sort(key=lambda c: c.speed_mbps or 0.0, reverse=True)

            # Bottom slice elimination
            num_to_eliminate = max(1, len(passed) // self.elimination_divisor)
            if len(passed) - num_to_eliminate < 1:
                num_to_eliminate = len(passed) - 1

            advancing = passed[:-num_to_eliminate]
            eliminated = passed[-num_to_eliminate:]

            eliminated_tiers.append(eliminated)
            ctx.event_bus.publish(
                StageDiagnostic(
                    stage_name=self.stage_name,
                    severity="info",
                    title=f"Round {round_num} Elimination",
                    detail=(
                        f"{len(passed)} passed, {len(failed)} failed; "
                        f"bottom {len(eliminated)} eliminated, {len(advancing)} advancing to Round {round_num + 1}."
                    ),
                    affected_count=len(eliminated),
                )
            )
            pool = advancing
            round_num += 1

        # Bonus point for final tournament winner
        if len(pool) == 1:
            winner = pool[0]
            winner.cumulative_score += self.points_per_win
            try:
                ctx.db.increment_node_score(
                    node_id=winner.node_id,
                    points=self.points_per_win,
                    reason="tournament_winner",
                )
            except Exception as err:
                logger.warning("Failed to increment winner bonus: %s", err)
            logger.info("Tournament Winner: %s (total %d pts)", winner.node_id, winner.cumulative_score)
            ctx.event_bus.publish(
                StageDiagnostic(
                    stage_name=self.stage_name,
                    severity="info",
                    title="Tournament Winner",
                    detail=(
                        f"Node {winner.node_id[:8]} won tournament (+{self.points_per_win} bonus, "
                        f"total {winner.cumulative_score} pts)."
                    ),
                    target=winner.node_id[:8],
                )
            )

        # Flatten tiers: [Winner pool] + [Eliminated tiers (reversed)] + [Round 1 failed]
        ordered_candidates: list[NodeCandidate] = []
        ordered_candidates.extend(pool)
        for tier in reversed(eliminated_tiers):
            ordered_candidates.extend(tier)
        ordered_candidates.extend(failed_in_round1)

        # Catch any candidate that wasn't in the tournament pool
        seen_ids = {c.node_id for c in ordered_candidates}
        for c in ctx.candidates:
            if c.node_id not in seen_ids:
                ordered_candidates.append(c)
                seen_ids.add(c.node_id)

        # Prune dead nodes (e.g. 3-strike failures reached in database)
        alive_ordered = [c for c in ordered_candidates if not c.is_dead]
        dead_count = len(ordered_candidates) - len(alive_ordered)
        if dead_count > 0:
            logger.info("SpeedTournamentStage: pruned %d dead candidate(s) (reached >=%d strikes).", dead_count, self.max_strikes)
            ctx.event_bus.publish(
                StageDiagnostic(
                    stage_name=self.stage_name,
                    severity="warning",
                    title="3-Strike Dead Pruning",
                    detail=f"Pruned {dead_count} node(s) reaching >= {self.max_strikes} consecutive Round 1 failures.",
                    affected_count=dead_count,
                )
            )

        # Assign tournament rank & sync to DB
        with ctx.db._get_connection() as conn:
            for rank, cand in enumerate(alive_ordered, start=1):
                cand.tournament_rank = rank
                conn.execute(
                    "UPDATE nodes SET current_tournament_rank = ? WHERE node_id = ?",
                    (rank, cand.node_id),
                )

        # Final ordering: cumulative_score DESC, tournament_rank ASC
        ctx.candidates = sorted(
            alive_ordered,
            key=lambda c: (-(c.cumulative_score or 0), c.tournament_rank or 999999),
        )

        logger.info(
            "SpeedTournamentStage finished: ranked %d candidates.",
            len(ctx.candidates),
        )
        return ctx
