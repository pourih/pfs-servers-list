"""GreyNoise IP reputation stage: drops nodes associated with scanning, botnets, or malicious traffic."""
from __future__ import annotations

import asyncio
import logging
import os
import random
import time
from typing import Any
import httpx

from src.core.config_builder import build_batch_xray_config
from src.core.runner import XrayBatchRunner
from src.events.models import GreyNoiseProgress, StageDiagnostic
from src.parser.fingerprint import append_to_blacklist
from src.pipeline.base import Stage, register_stage
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)

GREYNOISE_ENDPOINT = "https://check.labs.greynoise.io/"


@register_stage("greynoise_filter")
class GreyNoiseStage(Stage):
    """
    Queries GreyNoise IP Check via proxy exit IP to identify dirty or compromised nodes.
    Drops nodes flagged as malicious, mass internet scanning / botnet noise, or
    low-trust dynamic hosting infrastructure (Business Trust Level 3).
    Supports SQLite caching and automatic blacklisting.
    """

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
        self.two_pass = two_pass or extra_params.get("retry_unverified", False) or extra_params.get("two_rounds", False)

    def _evaluate_greynoise_data(self, data: dict[str, Any]) -> tuple[bool, str]:
        """
        Evaluate GreyNoise classification, VPN markers, and noise attributes.
        Returns: (is_dirty, dirty_reason)
        """
        classification = str(data.get("classification") or "unknown").lower()
        noise = bool(data.get("noise"))
        riot = bool(data.get("common_business_services") or data.get("riot"))
        trust_level = str(data.get("trust_level") or "").strip()
        bot = bool(data.get("bot"))
        vpn = bool(data.get("vpn") or data.get("vpn_detected") or data.get("proxy"))
        vpn_service = str(data.get("vpn_service") or data.get("vpn_name") or "").strip()

        # 1. Commercial VPN / Anonymizer detection
        if self.drop_vpn and (vpn or vpn_service):
            svc_name = f" ({vpn_service})" if vpn_service else ""
            return True, f"GreyNoise: Commercial VPN Detected{svc_name}"

        # 2. Explicitly malicious or botnet
        if classification == "malicious":
            return True, "GreyNoise: Malicious Activity"
        if bot:
            return True, "GreyNoise: Known Botnet"

        # 3. Low-trust hosting infrastructure (Business Trust Level 3, regardless of noise)
        if riot and self.drop_level_3_business and trust_level == "3":
            return True, "GreyNoise: Suspicious Hosting (Business Trust Level 3)"

        # 4. Observed internet noise / scanning
        if noise:
            # Only Trust Level 1 (e.g. Cloudflare, major authoritative DNS) is exempted
            if riot and trust_level == "1":
                return False, ""
            if riot and trust_level == "2":
                return True, "GreyNoise: Scanning Activity Observed (Trust Level 2)"
            if riot:
                return True, f"GreyNoise: Scanning Noise (trust_level={trust_level or 'unknown'})"
            return True, f"GreyNoise: Internet Scanning Noise ({classification})"

        return False, ""

    async def _query_greynoise_detailed(
        self,
        sem: asyncio.Semaphore,
        port: int,
    ) -> tuple[dict[str, Any] | None, bool, str | None]:
        """Query GreyNoise with HTTP 429 Retry-After backoff and optional API key header."""
        if getattr(self._query_greynoise, "__func__", None) is not GreyNoiseStage._query_greynoise:
            res = await self._query_greynoise(sem, port)
            return res, False, (None if res is not None else "GreyNoise query returned None")

        async with sem:
            proxy_url = f"socks5://127.0.0.1:{port}"
            headers = {
                "User-Agent": "curl/8.5.0",
                "Accept": "application/json",
                "Connection": "close",
            }
            api_key = os.getenv("GREYNOISE_API_KEY", "").strip()
            if api_key:
                headers["key"] = api_key

            last_err: str | None = None
            rate_limited = False
            for attempt in range(2):
                try:
                    async def _do_query() -> tuple[dict[str, Any] | None, bool, str | None]:
                        async with httpx.AsyncClient(
                            proxy=proxy_url,
                            timeout=httpx.Timeout(self.timeout_sec),
                            verify=False,
                            headers=headers,
                        ) as client:
                            resp = await client.get(GREYNOISE_ENDPOINT)
                            if resp.status_code == 200:
                                data = resp.json()
                                if isinstance(data, dict):
                                    return data, False, None
                                return None, False, "GreyNoise non-dict JSON"
                            if resp.status_code == 429:
                                retry_after = resp.headers.get("Retry-After", "")
                                return None, True, f"GreyNoise HTTP 429 rate limited (Retry-After: {retry_after or 'unset'})"
                            return None, False, f"GreyNoise HTTP {resp.status_code}"

                    res, is_rl, err_msg = await asyncio.wait_for(_do_query(), timeout=self.timeout_sec)
                    if res is not None:
                        return res, False, None
                    last_err = err_msg
                    if is_rl:
                        rate_limited = True
                        if attempt == 0:
                            await asyncio.sleep(1.0 + random.uniform(0.2, 0.8))
                            continue
                        return None, True, last_err
                except Exception as err:
                    last_err = str(err)
                    logger.debug("GreyNoise query attempt %d error on port %d: %s", attempt + 1, port, err)
                    if attempt == 0:
                        await asyncio.sleep(0.5)
            return None, rate_limited, last_err

    async def _query_greynoise(
        self,
        sem: asyncio.Semaphore,
        port: int,
    ) -> dict[str, Any] | None:
        """Query GreyNoise IP check through the node's local SOCKS proxy port."""
        res, _, _ = await self._query_greynoise_detailed(sem, port)
        return res

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        total_items = len(ctx.candidates)
        if not ctx.candidates:
            logger.info("GreyNoiseStage: no candidates to check.")
            return ctx

        completed_count = 0
        counter_lock = asyncio.Lock()
        sem = asyncio.Semaphore(self.concurrency)

        known_clean: list[NodeCandidate] = []
        needs_probe: list[NodeCandidate] = []

        # 1. Check SQLite reputation cache first (only if skip_known is True)
        for cand in ctx.candidates:
            if self.skip_known:
                exit_ip = cand.exit_ip
                if not exit_ip:
                    db_rec = ctx.db.get_node(cand.node_id)
                    if db_rec and db_rec.exit_ip:
                        exit_ip = db_rec.exit_ip
                        cand.exit_ip = exit_ip

                if exit_ip:
                    cached = ctx.db.get_cached_greynoise(exit_ip, ttl_days=self.cache_ttl_days)
                    if cached:
                        is_dirty = cached["is_dirty"]
                        reason = cached["dirty_reason"]
                        completed_count += 1
                        blacklisted_now = False

                        if is_dirty:
                            cand.is_dead = True
                            if self.auto_blacklist:
                                append_to_blacklist(
                                    ctx.config.paths.blacklist_file,
                                    cand.node,
                                    reason=reason,
                                    db=ctx.db,
                                )
                                blacklisted_now = True
                        else:
                            known_clean.append(cand)

                        ctx.event_bus.publish(
                            GreyNoiseProgress(
                                completed=completed_count,
                                total=total_items,
                                node_id=cand.node_id,
                                ip=exit_ip,
                                is_dirty=is_dirty,
                                reason=reason,
                                cached=True,
                                classification=str(cached.get("classification") or ""),
                                noise=bool(cached.get("noise")),
                                riot=bool(cached.get("common_business_services")),
                                trust_level=str(cached.get("trust_level") or ""),
                                pass_num=1,
                                auto_blacklisted=blacklisted_now,
                            )
                        )
                        continue

            needs_probe.append(cand)

        progress_total = total_items

        async def _probe_pool(
            pool: list[NodeCandidate],
            is_final_pass: bool,
            round_label: str = "Round 1",
            pass_num: int = 1,
        ) -> tuple[list[NodeCandidate], list[NodeCandidate]]:
            nonlocal completed_count, progress_total
            pass_clean: list[NodeCandidate] = []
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

                async def _probe_node_reputation(cand: NodeCandidate, port: int) -> None:
                    nonlocal completed_count
                    t_gn = time.perf_counter()
                    data = None
                    rate_limited = False
                    query_err: str | None = None
                    try:
                        data, rate_limited, query_err = await self._query_greynoise_detailed(sem, port)
                    except Exception as err:
                        query_err = str(err)
                        logger.debug("GreyNoise %s probe failed for %s: %s", round_label, cand.node_id, err)
                    elapsed_ms = round((time.perf_counter() - t_gn) * 1000.0, 1)

                    ip_str = cand.exit_ip or ""
                    is_dirty = False
                    dirty_reason = ""
                    unverified = False
                    classification = ""
                    noise_flag = False
                    riot_flag = False
                    trust_level = ""

                    if data:
                        ip_str = str(data.get("ip") or cand.exit_ip or "")
                        cand.exit_ip = ip_str or cand.exit_ip
                        classification = str(data.get("classification") or "")
                        noise_flag = bool(data.get("noise"))
                        riot_flag = bool(data.get("common_business_services") or data.get("riot"))
                        trust_level = str(data.get("trust_level") or "")
                        is_dirty, dirty_reason = self._evaluate_greynoise_data(data)

                        if ip_str:
                            cache_entry = dict(data)
                            cache_entry["is_dirty"] = is_dirty
                            cache_entry["dirty_reason"] = dirty_reason
                            ctx.db.set_cached_greynoise(ip_str, cache_entry)
                    elif rate_limited:
                        unverified = True
                        is_dirty = False
                        dirty_reason = "GreyNoise: HTTP 429 Rate Limited (gracefully retained)"
                    else:
                        unverified = True
                        dirty_reason = "GreyNoise: Unreachable / Failed Reputation Verification"
                        if is_final_pass and self.drop_unverified:
                            is_dirty = True

                    blacklisted_now = False
                    async with counter_lock:
                        completed_count += 1
                        curr_completed = completed_count
                        if rate_limited:
                            ctx.metadata["greynoise_rate_limited"] = ctx.metadata.get("greynoise_rate_limited", 0) + 1

                        if is_dirty:
                            logger.info(
                                "Dropped dirty candidate %s (%s): %s",
                                cand.node_id,
                                ip_str,
                                dirty_reason,
                            )
                            cand.is_dead = True
                            if self.auto_blacklist and not unverified:
                                append_to_blacklist(
                                    ctx.config.paths.blacklist_file,
                                    cand.node,
                                    reason=dirty_reason,
                                    db=ctx.db,
                                )
                                blacklisted_now = True
                        elif unverified and not rate_limited and not is_final_pass:
                            pass_unverified.append(cand)
                        else:
                            pass_clean.append(cand)

                    ctx.event_bus.publish(
                        GreyNoiseProgress(
                            completed=curr_completed,
                            total=progress_total,
                            node_id=cand.node_id,
                            ip=ip_str,
                            is_dirty=is_dirty,
                            reason=dirty_reason,
                            cached=False,
                            unverified=unverified,
                            classification=classification,
                            noise=noise_flag,
                            riot=riot_flag,
                            trust_level=trust_level,
                            pass_num=pass_num,
                            error=query_err,
                            elapsed_ms=elapsed_ms,
                            auto_blacklisted=blacklisted_now,
                            rate_limited=rate_limited,
                        )
                    )

                try:
                    async with XrayBatchRunner(
                        xray_binary=ctx.xray_binary,
                        config_dict=config_dict,
                        port_map=port_map,
                        startup_timeout_sec=ctx.config.xray.startup_timeout_sec,
                    ):
                        tasks = [
                            _probe_node_reputation(cand, port_map[cand.node_id])
                            for cand in batch
                            if cand.node_id in port_map
                        ]
                        await asyncio.gather(*tasks, return_exceptions=True)
                except Exception as batch_err:
                    logger.error("GreyNoise batch failed to launch Xray core: %s", batch_err)
                    ctx.event_bus.publish(
                        StageDiagnostic(
                            stage_name=self.stage_name,
                            severity="error",
                            title=f"Xray Batch {batch_idx}/{total_batches} Startup Failure",
                            detail=f"GreyNoise batch ({len(batch)} nodes) failed in {round_label}.",
                            error=str(batch_err),
                            target=f"batch_{batch_idx} (ports {ctx.config.xray.base_socks_port}+, binary: {ctx.xray_binary})",
                            affected_count=len(batch),
                        )
                    )
                    for cand in batch:
                        if is_final_pass and self.drop_unverified:
                            cand.is_dead = True
                        elif not is_final_pass:
                            pass_unverified.append(cand)
                        else:
                            pass_clean.append(cand)
                        async with counter_lock:
                            completed_count += 1
                            curr_c = completed_count
                        ctx.event_bus.publish(
                            GreyNoiseProgress(
                                completed=curr_c,
                                total=progress_total,
                                node_id=cand.node_id,
                                ip="",
                                is_dirty=is_final_pass and self.drop_unverified,
                                reason=f"Batch startup error: {batch_err}",
                                cached=False,
                                unverified=True,
                                pass_num=pass_num,
                                error=str(batch_err),
                            )
                        )

            return pass_clean, pass_unverified

        clean_pass1: list[NodeCandidate] = []
        unverified_pass1: list[NodeCandidate] = []
        if needs_probe:
            clean_pass1, unverified_pass1 = await _probe_pool(
                needs_probe,
                is_final_pass=(not self.two_pass),
                round_label="Round 1",
                pass_num=1,
            )

        clean_pass2: list[NodeCandidate] = []
        if self.two_pass and unverified_pass1:
            logger.info(
                "GreyNoiseStage: Round 1 complete with %d unverified candidate(s). Starting Round 2 retry...",
                len(unverified_pass1),
            )
            ctx.event_bus.publish(
                StageDiagnostic(
                    stage_name=self.stage_name,
                    severity="info",
                    title="Round 2 Retry",
                    detail=f"Retrying {len(unverified_pass1)} unverified candidate(s) from Round 1.",
                    affected_count=len(unverified_pass1),
                )
            )
            progress_total += len(unverified_pass1)
            clean_pass2, _ = await _probe_pool(
                unverified_pass1,
                is_final_pass=True,
                round_label="Round 2",
                pass_num=2,
            )

        # 3. Preserve original candidate order
        surviving_ids = (
            {c.node_id for c in known_clean}
            | {c.node_id for c in clean_pass1}
            | {c.node_id for c in clean_pass2}
        )
        ctx.candidates = [c for c in ctx.candidates if c.node_id in surviving_ids]
        rl_count = int(ctx.metadata.get("greynoise_rate_limited", 0) or 0)
        if rl_count > 0:
            ctx.event_bus.publish(
                StageDiagnostic(
                    stage_name=self.stage_name,
                    severity="warning",
                    title="GreyNoise HTTP 429 Rate Limit",
                    detail=f"{rl_count} node(s) hit GreyNoise HTTP 429 and were retained without blacklisting.",
                    affected_count=rl_count,
                )
            )

        dropped_count = total_items - len(ctx.candidates)
        logger.info(
            "GreyNoiseStage completed: %d clean nodes retained, %d dirty nodes dropped.",
            len(ctx.candidates),
            dropped_count,
        )
        return ctx
