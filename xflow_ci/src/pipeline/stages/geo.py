"""Geo lookup stage: resolves proxy exit IP, country, ISP, and Google perception."""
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
from src.pipeline.base import Stage, register_stage
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)


@register_stage("geo_lookup")
class GeoLookupStage(Stage):
    """
    Resolves proxy exit IP, geolocation, ISP, and Google landing perception.
    Filters out blocked regions (e.g. IR, RU, CN) or Google-restricted IPs.
    Supports smart caching (skip_known), two-pass retry for unresolved lookups,
    and automatic blacklisting for confirmed policy violations.
    """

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
            or bool(extra_params.get("retry_unverified", False))
            or bool(extra_params.get("two_rounds", False))
        )

    def _evaluate_candidate(
        self,
        cand: NodeCandidate,
        res_is_blocked: bool = False,
        rate_limited: bool = False,
    ) -> tuple[bool, bool, str]:
        """
        Evaluate policy rules for a candidate.
        Returns: (is_blocked, is_unresolved, block_reason)
        """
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
            elif not geo_unresolved:
                if cand.country_code.upper() != cand.google_country.upper():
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
        """Query geo lookup service through the node's local SOCKS port."""
        async with sem:
            proxy_url = f"socks5://127.0.0.1:{port}"
            return await geo_service.resolve_node_geo(
                proxy_url=proxy_url,
                timeout_sec=self.timeout_sec,
                check_google=self.check_google,
                blocked_countries=self.blocked_countries,
            )

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        total_items = len(ctx.candidates)
        if not ctx.candidates:
            logger.info("GeoLookupStage: no candidates to inspect.")
            return ctx

        geo_service = GeoLookupService(ctx.db, cache_ttl_days=self.cache_ttl_days)
        completed_count = 0
        progress_total = total_items
        counter_lock = asyncio.Lock()

        known_candidates: list[NodeCandidate] = []
        unknown_candidates: list[NodeCandidate] = []

        # 1. Partition into known vs unknown candidates
        for cand in ctx.candidates:
            is_known = False
            if self.skip_known:
                google_satisfied = not self.check_google or bool(
                    (cand.google_country and cand.google_country != "XX") or cand.is_google_bad
                )
                if cand.country_code and cand.country_code != "XX" and cand.isp and cand.isp != "Unknown" and google_satisfied:
                    is_known = True
                else:
                    db_rec = ctx.db.get_node(cand.node_id)
                    if db_rec and db_rec.geo_country and db_rec.geo_country != "XX" and db_rec.isp and db_rec.isp != "Unknown":
                        cand.country_code = db_rec.geo_country
                        cand.isp = db_rec.isp
                        cand.exit_ip = db_rec.exit_ip or cand.exit_ip
                        cand.google_country = db_rec.google_country or cand.google_country
                        cand.is_google_bad = bool(db_rec.is_google_bad)
                        if not self.check_google or bool(
                            (cand.google_country and cand.google_country != "XX") or cand.is_google_bad
                        ):
                            is_known = True
                    elif cand.exit_ip:
                        cached = ctx.db.get_cached_geo(cand.exit_ip, ttl_days=self.cache_ttl_days)
                        if cached and cached.get("country_code") and cached.get("country_code") != "XX":
                            cand.country_code = cached.get("country_code")
                            cand.isp = cached.get("isp") or cand.isp
                            cand.google_country = cached.get("google_country") or cand.google_country
                            cand.is_google_bad = bool(cached.get("is_google_bad"))
                            if not self.check_google or bool(
                                (cand.google_country and cand.google_country != "XX") or cand.is_google_bad
                            ):
                                is_known = True

            if is_known:
                known_candidates.append(cand)
            else:
                unknown_candidates.append(cand)

        # 2. Process already-known candidates (0 Xray / HTTP requests)
        surviving_known: list[NodeCandidate] = []
        for cand in known_candidates:
            t_known = time.perf_counter()
            completed_count += 1
            is_blocked, is_unresolved, block_reason = self._evaluate_candidate(cand)
            blacklisted_now = False

            if is_blocked:
                cand.is_dead = True
                logger.info("Dropped known candidate %s: %s", cand.node_id, block_reason)
                if self.auto_blacklist and not is_unresolved:
                    append_to_blacklist(
                        ctx.config.paths.blacklist_file,
                        cand.node,
                        reason=block_reason,
                        db=ctx.db,
                    )
                    blacklisted_now = True
            else:
                surviving_known.append(cand)

            ctx.event_bus.publish(
                GeoProgress(
                    completed=completed_count,
                    total=progress_total,
                    node_id=cand.node_id,
                    country_code=cand.country_code or "XX",
                    isp=cand.isp or "Unknown",
                    is_blocked=is_blocked,
                    cached=True,
                    google_country=cand.google_country or "",
                    reason=block_reason,
                    exit_ip=cand.exit_ip or "",
                    pass_num=1,
                    elapsed_ms=round((time.perf_counter() - t_known) * 1000.0, 2),
                    auto_blacklisted=blacklisted_now,
                )
            )

        # 3. Process unknown candidates in batches through Xray (with optional Round 2 retry)
        sem = asyncio.Semaphore(self.concurrency)

        async def _probe_pool(
            pool: list[NodeCandidate],
            is_final_pass: bool,
            round_label: str = "Round 1",
            pass_num: int = 1,
        ) -> tuple[list[NodeCandidate], list[NodeCandidate]]:
            nonlocal completed_count
            pass_surviving: list[NodeCandidate] = []
            pass_unverified: list[NodeCandidate] = []

            batches = [
                pool[i : i + self.batch_size]
                for i in range(0, len(pool), self.batch_size)
            ]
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
                        async def _resolve_node_and_report(cand: NodeCandidate, port: int) -> None:
                            nonlocal completed_count
                            t_geo = time.perf_counter()
                            res: dict[str, Any] = {}
                            probe_err: str | None = None
                            try:
                                res_val = await self._resolve_candidate(sem, geo_service, port)
                                if isinstance(res_val, dict):
                                    res = res_val
                                    probe_err = res.get("last_error")
                            except Exception as err:
                                probe_err = str(err)
                                logger.debug(
                                    "Geo %s resolution failed for %s: %s",
                                    round_label,
                                    cand.node_id,
                                    err,
                                )

                            elapsed_ms = round((time.perf_counter() - t_geo) * 1000.0, 1)
                            rate_limited = bool(res.get("rate_limited"))
                            cand.exit_ip = res.get("exit_ip") or cand.exit_ip
                            cand.country_code = res.get("country_code") or cand.country_code
                            cand.isp = res.get("isp") or cand.isp
                            cand.google_country = res.get("google_country") or cand.google_country
                            cand.is_google_bad = bool(res.get("is_google_bad"))

                            try:
                                ctx.db.upsert_node(cand.to_node_record())
                            except Exception as err:
                                logger.warning("Failed to update node in DB: %s", err)

                            is_blocked, is_unresolved, block_reason = self._evaluate_candidate(
                                cand,
                                res_is_blocked=bool(res.get("is_blocked")),
                                rate_limited=rate_limited,
                            )

                            reported_blocked = is_blocked
                            blacklisted_now = False
                            async with counter_lock:
                                completed_count += 1
                                curr_completed = completed_count
                                if rate_limited:
                                    ctx.metadata["geo_rate_limited"] = ctx.metadata.get("geo_rate_limited", 0) + 1

                                if is_unresolved and not is_final_pass:
                                    reported_blocked = False
                                    pass_unverified.append(cand)
                                elif not is_blocked:
                                    pass_surviving.append(cand)
                                else:
                                    cand.is_dead = True
                                    if self.auto_blacklist and not is_unresolved and not rate_limited:
                                        append_to_blacklist(
                                            ctx.config.paths.blacklist_file,
                                            cand.node,
                                            reason=block_reason,
                                            db=ctx.db,
                                        )
                                        blacklisted_now = True

                            ctx.event_bus.publish(
                                GeoProgress(
                                    completed=curr_completed,
                                    total=progress_total,
                                    node_id=cand.node_id,
                                    country_code=cand.country_code or "XX",
                                    isp=cand.isp or "Unknown",
                                    is_blocked=reported_blocked,
                                    cached=False,
                                    google_country=cand.google_country or "",
                                    reason=block_reason,
                                    exit_ip=cand.exit_ip or "",
                                    pass_num=pass_num,
                                    error=probe_err,
                                    elapsed_ms=elapsed_ms,
                                    auto_blacklisted=blacklisted_now,
                                    rate_limited=rate_limited,
                                )
                            )

                        tasks = [
                            _resolve_node_and_report(cand, port_map[cand.node_id])
                            for cand in batch
                            if cand.node_id in port_map
                        ]
                        await asyncio.gather(*tasks, return_exceptions=True)
                except Exception as batch_err:
                    logger.error("Geo batch failed to launch Xray core: %s", batch_err)
                    ctx.event_bus.publish(
                        StageDiagnostic(
                            stage_name=self.stage_name,
                            severity="error",
                            title=f"Xray Batch {batch_idx}/{total_batches} Startup Failure",
                            detail=f"Geo batch ({len(batch)} nodes) failed in {round_label}.",
                            error=str(batch_err),
                            target=f"batch_{batch_idx} (ports {ctx.config.xray.base_socks_port}+, binary: {ctx.xray_binary})",
                            affected_count=len(batch),
                        )
                    )
                    for cand in batch:
                        if not is_final_pass:
                            pass_unverified.append(cand)
                        else:
                            cand.is_dead = True
                        async with counter_lock:
                            completed_count += 1
                            curr_c = completed_count
                        ctx.event_bus.publish(
                            GeoProgress(
                                completed=curr_c,
                                total=progress_total,
                                node_id=cand.node_id,
                                country_code=cand.country_code or "XX",
                                isp=cand.isp or "Unknown",
                                is_blocked=is_final_pass,
                                cached=False,
                                google_country="",
                                reason=f"Batch startup error: {batch_err}",
                                exit_ip=cand.exit_ip or "",
                                pass_num=pass_num,
                                error=str(batch_err),
                            )
                        )

            return pass_surviving, pass_unverified

        surviving_pass1: list[NodeCandidate] = []
        unverified_pass1: list[NodeCandidate] = []
        if unknown_candidates:
            surviving_pass1, unverified_pass1 = await _probe_pool(
                unknown_candidates,
                is_final_pass=(not self.two_pass),
                round_label="Round 1",
                pass_num=1,
            )

        surviving_pass2: list[NodeCandidate] = []
        if self.two_pass and unverified_pass1:
            logger.info(
                "GeoLookupStage: Round 1 complete with %d unresolved candidate(s). Starting Round 2 retry...",
                len(unverified_pass1),
            )
            ctx.event_bus.publish(
                StageDiagnostic(
                    stage_name=self.stage_name,
                    severity="info",
                    title="Round 2 Retry",
                    detail=f"Retrying {len(unverified_pass1)} unresolved candidate(s) from Round 1.",
                    affected_count=len(unverified_pass1),
                )
            )
            progress_total += len(unverified_pass1)
            surviving_pass2, _ = await _probe_pool(
                unverified_pass1,
                is_final_pass=True,
                round_label="Round 2",
                pass_num=2,
            )

        # 4. Reconstruct candidate list preserving original order
        surviving_ids = (
            {c.node_id for c in surviving_known}
            | {c.node_id for c in surviving_pass1}
            | {c.node_id for c in surviving_pass2}
        )
        ctx.candidates = [c for c in ctx.candidates if c.node_id in surviving_ids]
        rl_count = int(ctx.metadata.get("geo_rate_limited", 0) or 0)
        if rl_count > 0:
            ctx.event_bus.publish(
                StageDiagnostic(
                    stage_name=self.stage_name,
                    severity="warning",
                    title="Geo/Google HTTP 429 Rate Limit",
                    detail=f"{rl_count} lookup(s) hit HTTP 429 on shared runner/proxy IPs and were gracefully retained.",
                    affected_count=rl_count,
                )
            )

        logger.info(
            "GeoLookupStage completed: %d of %d candidates passed geo/regional checks (%d cached).",
            len(ctx.candidates),
            total_items,
            len(surviving_known),
        )
        return ctx