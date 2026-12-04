"""GreyNoise IP reputation stage: drops scanning, botnet, VPN, and low-trust hosting nodes."""
from __future__ import annotations

import asyncio
import logging
import random
import time
from typing import Any
import httpx

from src.core.config_builder import build_batch_xray_config
from src.core.runner import XrayBatchRunner
from src.events.models import GreyNoiseProgress, StageDiagnostic
from src.parser.fingerprint import append_to_blacklist
from src.pipeline.base import Stage, register_stage, run_xray_batches
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)
GREYNOISE_ENDPOINT = "https://check.labs.greynoise.io/"


@register_stage("greynoise_filter")
class GreyNoiseStage(Stage):
    """Queries GreyNoise IP Check via proxy exit IP with SQLite caching, 429 retention, and two-pass retry."""

    stage_name = "greynoise_filter"

    def __init__(
        self,
        batch_size: int = 40,
        concurrency: int = 10,
        timeout_sec: float = 6.0,
        cache_ttl_days: int = 7,
        drop_level_3_business: bool = True,
        drop_unverified: bool = True,
        drop_vpn: bool = True,
        auto_blacklist: bool = True,
        skip_known: bool = True,
        two_pass: bool = False,
        **extra_params: Any,
    ) -> None:
        super().__init__(**extra_params)
        self.batch_size = max(1, batch_size)
        self.concurrency = concurrency
        self.timeout_sec = timeout_sec
        self.cache_ttl_days = cache_ttl_days
        self.drop_level_3_business = drop_level_3_business
        self.drop_unverified = drop_unverified
        self.drop_vpn = drop_vpn
        self.auto_blacklist = auto_blacklist
        self.skip_known = skip_known
        self.two_pass = (
            two_pass
            or bool(extra_params.get("retry_unverified"))
            or bool(extra_params.get("two_rounds"))
        )

    def _evaluate_greynoise_data(self, data: dict[str, Any]) -> tuple[bool, str]:
        """Evaluate GreyNoise JSON response and return (is_dirty, reason)."""
        classification = str(data.get("classification") or "unknown").lower()
        noise = bool(data.get("noise"))
        riot = bool(data.get("common_business_services") or data.get("riot"))
        trust = str(data.get("trust_level") or "").strip()
        vpn = bool(data.get("vpn") or data.get("vpn_detected") or data.get("proxy"))
        vpn_svc = str(data.get("vpn_service") or data.get("vpn_name") or "").strip()

        if self.drop_vpn and (vpn or vpn_svc):
            return True, f"GreyNoise: Commercial VPN Detected{f' ({vpn_svc})' if vpn_svc else ''}"
        if classification == "malicious":
            return True, "GreyNoise: Malicious Activity"
        if data.get("bot"):
            return True, "GreyNoise: Known Botnet"
        if riot and self.drop_level_3_business and trust == "3":
            return True, "GreyNoise: Suspicious Hosting (Business Trust Level 3)"
        if noise:
            if riot and trust == "1":
                return False, ""
            if riot and trust == "2":
                return True, "GreyNoise: Scanning Activity Observed (Trust Level 2)"
            return True, (
                f"GreyNoise: Scanning Noise (trust_level={trust or 'unknown'})"
                if riot
                else f"GreyNoise: Internet Scanning Noise ({classification})"
            )
        return False, ""

    async def _query_greynoise_detailed(
        self,
        sem: asyncio.Semaphore,
        port: int,
    ) -> tuple[dict[str, Any] | None, bool, str | None]:
        """Query GreyNoise with HTTP 429 Retry-After backoff and transient 5xx retry."""
        if getattr(self._query_greynoise, "__func__", None) is not GreyNoiseStage._query_greynoise:
            res = await self._query_greynoise(sem, port)
            return res, False, (None if res is not None else "GreyNoise query returned None")

        async with sem:
            headers = {"User-Agent": "curl/8.5.0", "Accept": "application/json", "Connection": "close"}

            last_err: str | None = None
            rate_limited = False
            for attempt in range(2):
                try:
                    async def _do_query() -> tuple[dict[str, Any] | None, bool, int | None, str | None]:
                        async with httpx.AsyncClient(
                            proxy=f"socks5://127.0.0.1:{port}",
                            timeout=httpx.Timeout(self.timeout_sec),
                            verify=False,
                            headers=headers,
                        ) as client:
                            resp = await client.get(GREYNOISE_ENDPOINT)
                            if resp.status_code == 200:
                                data = resp.json()
                                if isinstance(data, dict):
                                    return data, False, 200, None
                                return None, False, 200, "GreyNoise non-dict JSON"
                            if resp.status_code == 429:
                                retry_after = resp.headers.get("Retry-After", "")
                                return (
                                    None,
                                    True,
                                    429,
                                    f"GreyNoise HTTP 429 rate limited (Retry-After: {retry_after or 'unset'})",
                                )
                            return None, False, resp.status_code, f"GreyNoise HTTP {resp.status_code}"

                    res, is_rl, status_code, err_msg = await asyncio.wait_for(
                        _do_query(), timeout=self.timeout_sec
                    )
                    if res is not None:
                        return res, False, None
                    last_err = err_msg
                    if is_rl:
                        rate_limited = True
                        if attempt == 0:
                            await asyncio.sleep(1.0 + random.uniform(0.2, 0.8))
                            continue
                        return None, True, last_err
                    if status_code in (500, 502, 503, 504) and attempt == 0:
                        await asyncio.sleep(0.5 + random.uniform(0.1, 0.4))
                except Exception as err:
                    last_err = str(err) or type(err).__name__
                    logger.debug("GreyNoise query attempt %d error on port %d: %s", attempt + 1, port, last_err)
                    if attempt == 0:
                        await asyncio.sleep(0.5)
            return None, rate_limited, last_err

    async def _query_greynoise(self, sem: asyncio.Semaphore, port: int) -> dict[str, Any] | None:
        """Query GreyNoise IP check through the node's local SOCKS proxy port."""
        res, _, _ = await self._query_greynoise_detailed(sem, port)
        return res

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        if not ctx.candidates:
            return ctx

        total_items = len(ctx.candidates)
        completed = 0
        lock = asyncio.Lock()
        known_clean: list[NodeCandidate] = []
        needs_probe: list[NodeCandidate] = []

        for cand in ctx.candidates:
            if self.skip_known:
                if not cand.exit_ip and (rec := ctx.db.get_node(cand.node_id)) and rec.exit_ip:
                    cand.exit_ip = rec.exit_ip
                if cand.exit_ip and (cached := ctx.db.get_cached_greynoise(cand.exit_ip, ttl_days=self.cache_ttl_days)):
                    is_dirty, reason = cached["is_dirty"], cached["dirty_reason"]
                    completed += 1
                    bl_now = False
                    if is_dirty:
                        cand.is_dead = True
                        if self.auto_blacklist:
                            append_to_blacklist(ctx.config.paths.blacklist_file, cand.node, reason=reason, db=ctx.db)
                            bl_now = True
                    else:
                        known_clean.append(cand)
                    ctx.event_bus.publish(GreyNoiseProgress(
                        completed=completed,
                        total=total_items,
                        node_id=cand.node_id,
                        ip=cand.exit_ip,
                        is_dirty=is_dirty,
                        reason=reason,
                        cached=True,
                        classification=str(cached.get("classification") or ""),
                        noise=bool(cached.get("noise")),
                        riot=bool(cached.get("common_business_services")),
                        trust_level=str(cached.get("trust_level") or ""),
                        pass_num=1,
                        auto_blacklisted=bl_now,
                    ))
                    continue
            needs_probe.append(cand)

        async def _probe_pool(
            pool: list[NodeCandidate],
            is_final: bool,
            pass_num: int = 1,
        ) -> tuple[list[NodeCandidate], list[NodeCandidate]]:
            nonlocal completed
            pass_clean: list[NodeCandidate] = []
            pass_unv: list[NodeCandidate] = []

            async def _worker(cand: NodeCandidate, port: int, sem: asyncio.Semaphore, b_idx: int, total_b: int) -> None:
                nonlocal completed
                t0 = time.perf_counter()
                data: dict[str, Any] | None = None
                rl = False
                q_err: str | None = None
                try:
                    data, rl, q_err = await self._query_greynoise_detailed(sem, port)
                except Exception as err:
                    q_err = str(err) or type(err).__name__

                ip_str = cand.exit_ip or ""
                is_dirty = False
                dirty_reason = ""
                unv = False
                cls = ""
                noise_f = False
                riot_f = False
                trust_l = ""
                if data:
                    ip_str = str(data.get("ip") or cand.exit_ip or "")
                    cand.exit_ip = ip_str or cand.exit_ip
                    cls = str(data.get("classification") or "")
                    noise_f = bool(data.get("noise"))
                    riot_f = bool(data.get("common_business_services") or data.get("riot"))
                    trust_l = str(data.get("trust_level") or "")
                    is_dirty, dirty_reason = self._evaluate_greynoise_data(data)
                    if ip_str:
                        ctx.db.set_cached_greynoise(ip_str, {**data, "is_dirty": is_dirty, "dirty_reason": dirty_reason})
                elif rl:
                    unv = True
                    is_dirty = False
                    dirty_reason = "GreyNoise: HTTP 429 Rate Limited (gracefully retained)"
                else:
                    unv = True
                    dirty_reason = "GreyNoise: Unreachable / Failed Reputation Verification"
                    is_dirty = bool(is_final and self.drop_unverified)

                bl_now = False
                async with lock:
                    completed += 1
                    curr_c = completed
                    if rl:
                        ctx.metadata["greynoise_rate_limited"] = ctx.metadata.get("greynoise_rate_limited", 0) + 1
                    if is_dirty:
                        cand.is_dead = True
                        if self.auto_blacklist and not unv:
                            append_to_blacklist(ctx.config.paths.blacklist_file, cand.node, reason=dirty_reason, db=ctx.db)
                            bl_now = True
                    elif unv and not rl and not is_final:
                        pass_unv.append(cand)
                    else:
                        pass_clean.append(cand)

                ctx.event_bus.publish(GreyNoiseProgress(
                    completed=curr_c,
                    total=total_items,
                    node_id=cand.node_id,
                    ip=ip_str,
                    is_dirty=is_dirty,
                    reason=dirty_reason,
                    cached=False,
                    unverified=unv,
                    classification=cls,
                    noise=noise_f,
                    riot=riot_f,
                    trust_level=trust_l,
                    pass_num=pass_num,
                    error=q_err,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                    auto_blacklisted=bl_now,
                    rate_limited=rl,
                ))

            async def _on_err(batch: list[NodeCandidate], b_idx: int, total_b: int, err: Exception) -> None:
                nonlocal completed
                for cand in batch:
                    if is_final and self.drop_unverified:
                        cand.is_dead = True
                    elif not is_final:
                        pass_unv.append(cand)
                    else:
                        pass_clean.append(cand)
                    async with lock:
                        completed += 1
                        curr_c = completed
                    ctx.event_bus.publish(GreyNoiseProgress(
                        completed=curr_c,
                        total=total_items,
                        node_id=cand.node_id,
                        ip="",
                        is_dirty=is_final and self.drop_unverified,
                        reason=f"Batch startup error: {err}",
                        unverified=True,
                        pass_num=pass_num,
                        error=str(err) or type(err).__name__,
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
            return pass_clean, pass_unv

        c1, u1 = await _probe_pool(needs_probe, is_final=(not self.two_pass), pass_num=1) if needs_probe else ([], [])
        c2: list[NodeCandidate] = []
        if self.two_pass and u1:
            total_items += len(u1)
            ctx.event_bus.publish(StageDiagnostic(
                stage_name=self.stage_name,
                severity="info",
                title="Round 2 Retry",
                detail=f"Retrying {len(u1)} unverified candidate(s) in Round 2.",
                affected_count=len(u1),
            ))
            c2, _ = await _probe_pool(u1, is_final=True, pass_num=2)

        rl_cnt = ctx.metadata.get("greynoise_rate_limited", 0)
        if rl_cnt:
            ctx.event_bus.publish(StageDiagnostic(
                stage_name=self.stage_name,
                severity="warning",
                title="GreyNoise HTTP 429 Rate Limit",
                detail=f"{rl_cnt} node(s) encountered GreyNoise HTTP 429 rate limiting and were retained.",
                affected_count=rl_cnt,
            ))

        ctx.candidates = known_clean + c1 + c2
        return ctx
