"""Geo lookup stage: resolves proxy exit IP, country, city, ISP, and Google perception."""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from src.core.config_builder import build_batch_xray_config
from src.core.runner import XrayBatchRunner
from src.events.models import GeoProgress, StageDiagnostic
from src.geo.google_check import DEFAULT_BLOCKED_COUNTRIES, is_country_blocked
from src.geo.ip_lookup import GeoLookupService
from src.parser.fingerprint import append_to_blacklist
from src.pipeline.base import Stage, register_stage, run_xray_batches
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)


@register_stage("geo_lookup")
class GeoLookupStage(Stage):
    """Resolves exit IP, GeoIP, city, ISP, and Google country with caching, 429 retention, and two-pass retry."""

    stage_name = "geo_lookup"

    def __init__(
        self,
        batch_size: int = 40,
        concurrency: int = 20,
        cache_ttl_days: int = 7,
        blocked_countries: list[str] | None = None,
        filter_bad_google: bool = True,
        check_google: bool = True,
        require_google_match: bool = True,
        drop_unresolved_google: bool = True,
        timeout_sec: float = 6.0,
        skip_known: bool = True,
        auto_blacklist: bool = False,
        two_pass: bool = False,
        **extra_params: Any,
    ) -> None:
        super().__init__(**extra_params)
        self.batch_size = max(1, batch_size)
        self.concurrency = concurrency
        self.cache_ttl_days = cache_ttl_days
        self.blocked_countries = (
            [c.upper() for c in blocked_countries]
            if blocked_countries is not None
            else list(DEFAULT_BLOCKED_COUNTRIES)
        )
        self.filter_bad_google = filter_bad_google
        self.check_google = check_google
        self.require_google_match = (
            extra_params.get("require_google_match")
            if extra_params.get("require_google_match") is not None
            else (
                extra_params.get("drop_mismatched_google")
                if extra_params.get("drop_mismatched_google") is not None
                else require_google_match
            )
        )
        self.drop_unresolved_google = drop_unresolved_google
        self.timeout_sec = timeout_sec
        self.skip_known = skip_known
        self.auto_blacklist = auto_blacklist
        self.two_pass = (
            two_pass
            or bool(extra_params.get("retry_unverified"))
            or bool(extra_params.get("two_rounds"))
        )

    def _evaluate_candidate(
        self,
        cand: NodeCandidate,
        res_is_blocked: bool = False,
        rate_limited: bool = False,
    ) -> tuple[bool, bool, str]:
        """Evaluate policy rules for a candidate and return (is_blocked, is_unresolved, reason)."""
        if self.blocked_countries:
            if is_country_blocked(cand.country_code, self.blocked_countries):
                return True, False, f"Banned Region: {cand.country_code}"
            if cand.google_country and is_country_blocked(cand.google_country, self.blocked_countries):
                return True, False, f"Banned Google Region: {cand.google_country}"
        if self.filter_bad_google and cand.is_google_bad:
            return True, False, "Google Blocked / CAPTCHA challenge"

        geo_unresolved = not cand.country_code or cand.country_code == "XX"
        google_unresolved = self.check_google and (not cand.google_country or cand.google_country == "XX")
        if self.check_google and self.require_google_match:
            if google_unresolved:
                if self.drop_unresolved_google and not rate_limited:
                    return True, True, "Google Country Undetected / Unresolved"
            elif not geo_unresolved and cand.country_code.upper() != cand.google_country.upper():
                return (
                    True,
                    False,
                    f"Geo Mismatch: GeoIP ({cand.country_code.upper()}) != Google ({cand.google_country.upper()})",
                )
        if res_is_blocked:
            return True, False, f"Banned Region: {cand.country_code or 'Blocked'}"
        if geo_unresolved or google_unresolved:
            if rate_limited:
                return False, False, "HTTP 429 rate limited (gracefully retained)"
            return False, True, ""
        return False, False, ""

    async def _resolve_candidate(
        self,
        sem: asyncio.Semaphore,
        geo_service: GeoLookupService,
        port: int,
    ) -> dict[str, Any]:
        """Resolve GeoIP and Google perception via the node's local SOCKS5 port."""
        async with sem:
            return await geo_service.resolve_node_geo(
                proxy_url=f"socks5://127.0.0.1:{port}",
                timeout_sec=self.timeout_sec,
                check_google=self.check_google,
                blocked_countries=self.blocked_countries,
            )

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        if not ctx.candidates:
            return ctx

        geo_service = GeoLookupService(ctx.db, cache_ttl_days=self.cache_ttl_days)
        total_items = len(ctx.candidates)
        completed = 0
        lock = asyncio.Lock()
        known: list[NodeCandidate] = []
        unknown: list[NodeCandidate] = []
        surviving_known: list[NodeCandidate] = []

        def _google_ok(cand: NodeCandidate) -> bool:
            return not self.check_google or bool(
                (cand.google_country and cand.google_country != "XX") or cand.is_google_bad
            )

        for cand in ctx.candidates:
            is_known = False
            if self.skip_known:
                if (
                    cand.country_code
                    and cand.country_code != "XX"
                    and cand.isp
                    and cand.isp != "Unknown"
                    and _google_ok(cand)
                ):
                    is_known = True
                elif (
                    (rec := ctx.db.get_node(cand.node_id))
                    and rec.geo_country
                    and rec.geo_country != "XX"
                    and rec.isp
                    and rec.isp != "Unknown"
                ):
                    cand.country_code = rec.geo_country
                    cand.exit_city = rec.exit_city or cand.exit_city
                    cand.isp = rec.isp
                    cand.exit_ip = rec.exit_ip or cand.exit_ip
                    cand.google_country = rec.google_country or cand.google_country
                    cand.is_google_bad = bool(rec.is_google_bad)
                    is_known = _google_ok(cand)
                elif (
                    cand.exit_ip
                    and (cached := ctx.db.get_cached_geo(cand.exit_ip, ttl_days=self.cache_ttl_days))
                    and cached.get("country_code") not in (None, "", "XX")
                ):
                    cand.country_code = cached["country_code"]
                    cand.exit_city = cached.get("exit_city") or cand.exit_city
                    cand.isp = cached.get("isp") or cand.isp
                    cand.google_country = cached.get("google_country") or cand.google_country
                    cand.is_google_bad = bool(cached.get("is_google_bad"))
                    is_known = _google_ok(cand)
            (known if is_known else unknown).append(cand)

        for cand in known:
            t0 = time.perf_counter()
            completed += 1
            blocked, unres, reason = self._evaluate_candidate(cand)
            bl_now = False
            if blocked:
                cand.is_dead = True
                if self.auto_blacklist and not unres:
                    append_to_blacklist(ctx.config.paths.blacklist_file, cand.node, reason=reason, db=ctx.db)
                    bl_now = True
            else:
                surviving_known.append(cand)
            ctx.event_bus.publish(GeoProgress(
                completed=completed,
                total=total_items,
                node_id=cand.node_id,
                country_code=cand.country_code or "XX",
                isp=cand.isp or "Unknown",
                is_blocked=blocked,
                cached=True,
                google_country=cand.google_country or "",
                reason=reason,
                exit_ip=cand.exit_ip or "",
                pass_num=1,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                auto_blacklisted=bl_now,
            ))

        async def _probe_pool(
            pool: list[NodeCandidate],
            is_final: bool,
            pass_num: int = 1,
        ) -> tuple[list[NodeCandidate], list[NodeCandidate]]:
            nonlocal completed
            surviving: list[NodeCandidate] = []
            unverified: list[NodeCandidate] = []

            async def _worker(cand: NodeCandidate, port: int, sem: asyncio.Semaphore, b_idx: int, total_b: int) -> None:
                nonlocal completed
                t0 = time.perf_counter()
                res: dict[str, Any] = {}
                probe_err: str | None = None
                try:
                    rv = await self._resolve_candidate(sem, geo_service, port)
                    if isinstance(rv, dict):
                        res = rv
                        probe_err = rv.get("last_error")
                except Exception as err:
                    probe_err = str(err)

                rl = bool(res.get("rate_limited"))
                cand.exit_ip = res.get("exit_ip") or cand.exit_ip
                cand.country_code = res.get("country_code") or cand.country_code
                cand.exit_city = res.get("exit_city") or res.get("city") or cand.exit_city
                cand.isp = res.get("isp") or cand.isp
                cand.google_country = res.get("google_country") or cand.google_country
                cand.is_google_bad = bool(res.get("is_google_bad"))
                try:
                    ctx.db.upsert_node(cand.to_node_record())
                except Exception as err:
                    logger.warning("Failed to update node in DB: %s", err)

                blocked, unres, reason = self._evaluate_candidate(
                    cand,
                    res_is_blocked=bool(res.get("is_blocked")),
                    rate_limited=rl,
                )
                reported_blocked = blocked
                bl_now = False
                async with lock:
                    completed += 1
                    curr_c = completed
                    if rl:
                        ctx.metadata["geo_rate_limited"] = ctx.metadata.get("geo_rate_limited", 0) + 1
                    if unres and not is_final:
                        reported_blocked = False
                        unverified.append(cand)
                    elif not blocked:
                        surviving.append(cand)
                    else:
                        cand.is_dead = True
                        if self.auto_blacklist and not unres and not rl:
                            append_to_blacklist(ctx.config.paths.blacklist_file, cand.node, reason=reason, db=ctx.db)
                            bl_now = True

                ctx.event_bus.publish(GeoProgress(
                    completed=curr_c,
                    total=total_items,
                    node_id=cand.node_id,
                    country_code=cand.country_code or "XX",
                    isp=cand.isp or "Unknown",
                    is_blocked=reported_blocked,
                    cached=False,
                    google_country=cand.google_country or "",
                    reason=reason,
                    exit_ip=cand.exit_ip or "",
                    pass_num=pass_num,
                    error=probe_err,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                    auto_blacklisted=bl_now,
                    rate_limited=rl,
                ))

            async def _on_err(batch: list[NodeCandidate], b_idx: int, total_b: int, err: Exception) -> None:
                nonlocal completed
                for cand in batch:
                    if not is_final:
                        unverified.append(cand)
                    else:
                        cand.is_dead = True
                    async with lock:
                        completed += 1
                        curr_c = completed
                    ctx.event_bus.publish(GeoProgress(
                        completed=curr_c,
                        total=total_items,
                        node_id=cand.node_id,
                        country_code="XX",
                        isp="Unknown",
                        is_blocked=is_final,
                        reason=f"Batch startup error: {err}",
                        pass_num=pass_num,
                        error=str(err),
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
            return surviving, unverified

        surv1, unv1 = await _probe_pool(unknown, is_final=(not self.two_pass), pass_num=1) if unknown else ([], [])
        surv2: list[NodeCandidate] = []
        if self.two_pass and unv1:
            total_items += len(unv1)
            ctx.event_bus.publish(StageDiagnostic(
                stage_name=self.stage_name,
                severity="info",
                title="Round 2 Retry",
                detail=f"Retrying {len(unv1)} unresolved candidate(s) in Round 2.",
                affected_count=len(unv1),
            ))
            surv2, _ = await _probe_pool(unv1, is_final=True, pass_num=2)

        rl_cnt = int(ctx.metadata.get("geo_rate_limited", 0) or 0)
        if rl_cnt > 0:
            ctx.event_bus.publish(StageDiagnostic(
                stage_name=self.stage_name,
                severity="warning",
                title="Geo/Google HTTP 429 Rate Limit",
                detail=f"{rl_cnt} lookup(s) hit HTTP 429 on shared runner/proxy IPs and were gracefully retained.",
                affected_count=rl_cnt,
            ))

        ctx.candidates = surviving_known + surv1 + surv2
        return ctx
