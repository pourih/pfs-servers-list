"""IP stability stage: detects dynamic rotating proxies by probing exit IPs over time."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from typing import Any
import httpx

from src.core.config_builder import build_batch_xray_config
from src.core.runner import XrayBatchRunner
from src.events.models import StabilityProgress, StageDiagnostic
from src.parser.fingerprint import append_to_blacklist
from src.pipeline.base import Stage, register_stage
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)

DEFAULT_IP_SERVICES = [
    "https://cloudflare.com/cdn-cgi/trace",
    "https://api.ipify.org?format=json",
    "https://get.geojs.io/v1/ip.json",
]


@register_stage("ip_stability")
class IPStabilityStage(Stage):
    """
    Detects dynamic/rotating proxies by taking multiple consecutive exit IP probes
    separated by an interval. Supports retrying only unresolved nodes via two_pass
    and optionally dropping IPv6 exit nodes.
    """

    stage_name = "ip_stability"

    def __init__(
        self,
        batch_size: int = 40,
        concurrency: int = 15,
        probes: int = 2,
        interval_sec: float = 1.5,
        timeout_sec: float = 5.0,
        drop_unresolved: bool = True,
        drop_ipv6: bool = False,
        auto_blacklist: bool = True,
        two_pass: bool = False,
        **extra_params: Any,
    ) -> None:
        super().__init__(**extra_params)
        self.batch_size = max(1, batch_size)
        self.concurrency = concurrency
        self.probes = max(2, probes)
        self.interval_sec = max(0.5, interval_sec)
        self.timeout_sec = timeout_sec
        self.drop_unresolved = drop_unresolved
        self.drop_ipv6 = drop_ipv6
        self.auto_blacklist = auto_blacklist
        self.two_pass = (
            two_pass
            or bool(extra_params.get("retry_unverified", False))
            or bool(extra_params.get("two_rounds", False))
        )

    @staticmethod
    def _is_ipv6(ip_str: str) -> bool:
        if not ip_str:
            return False
        try:
            return ipaddress.ip_address(ip_str.strip()).version == 6
        except ValueError:
            return False

    async def _fetch_current_ip(self, proxy_url: str) -> str:
        """Fetch current public exit IP via a dedicated connection across redundant endpoints."""
        headers = {
            "User-Agent": "curl/8.5.0",
            "Connection": "close",
        }
        for url in DEFAULT_IP_SERVICES:
            try:
                async with httpx.AsyncClient(
                    proxy=proxy_url,
                    verify=False,
                    timeout=httpx.Timeout(self.timeout_sec),
                    headers=headers,
                ) as client:
                    resp = await client.get(url)
                    if resp.status_code == 200:
                        ip = ""
                        if "cdn-cgi/trace" in url:
                            for line in resp.text.splitlines():
                                if line.startswith("ip="):
                                    ip = line.split("=", 1)[1].strip()
                                    break
                        else:
                            data = resp.json()
                            if isinstance(data, dict):
                                ip = str(data.get("ip", "")).strip()

                        if ip:
                            try:
                                return str(ipaddress.ip_address(ip))
                            except ValueError:
                                return ip
            except Exception as err:
                logger.debug("IP probe via %s failed: %s", url, err)
                continue
        return ""

    async def _check_node_stability(
        self,
        sem: asyncio.Semaphore,
        port: int,
    ) -> tuple[bool, str, str]:
        """
        Check if exit IP changes across consecutive probes using separate connections.
        Returns: (is_rotating, first_ip, last_ip)
        """
        async with sem:
            proxy_url = f"socks5://127.0.0.1:{port}"
            first_ip = ""
            last_ip = ""

            try:
                first_ip = await self._fetch_current_ip(proxy_url)
                if not first_ip:
                    return False, "", ""

                last_ip = first_ip

                for _ in range(self.probes - 1):
                    await asyncio.sleep(self.interval_sec)
                    curr_ip = await self._fetch_current_ip(proxy_url)
                    if not curr_ip:
                        return False, first_ip, ""

                    if curr_ip != first_ip:
                        return True, first_ip, curr_ip

                    last_ip = curr_ip

                return False, first_ip, last_ip
            except Exception as err:
                logger.debug("IP stability probe error on port %d: %s", port, err)
                return False, first_ip, last_ip

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        total_items = len(ctx.candidates)
        if not ctx.candidates:
            logger.info("IPStabilityStage: no candidates to check.")
            return ctx

        completed_count = 0
        progress_total = total_items
        counter_lock = asyncio.Lock()
        sem = asyncio.Semaphore(self.concurrency)

        needs_probe: list[NodeCandidate] = []
        for cand in ctx.candidates:
            if self.drop_ipv6 and self._is_ipv6(cand.exit_ip or ""):
                completed_count += 1
                cand.is_dead = True
                logger.info("Dropped IPv6 candidate %s: %s", cand.node_id, cand.exit_ip)
                blacklisted_now = False
                if self.auto_blacklist:
                    append_to_blacklist(
                        ctx.config.paths.blacklist_file,
                        cand.node,
                        reason=f"IPv6 Exit IP: {cand.exit_ip}",
                        db=ctx.db,
                    )
                    blacklisted_now = True
                ctx.event_bus.publish(
                    StabilityProgress(
                        completed=completed_count,
                        total=progress_total,
                        node_id=cand.node_id,
                        is_rotating=False,
                        ip1=cand.exit_ip or "",
                        ip2="",
                        unresolved=True,
                        probes=self.probes,
                        interval_sec=self.interval_sec,
                        reason=f"IPv6 Exit IP: {cand.exit_ip}",
                        pass_num=1,
                        auto_blacklisted=blacklisted_now,
                    )
                )
                continue
            needs_probe.append(cand)

        async def _probe_pool(
            pool: list[NodeCandidate],
            is_final_pass: bool,
            round_label: str = "Round 1",
            pass_num: int = 1,
        ) -> tuple[list[NodeCandidate], list[NodeCandidate]]:
            nonlocal completed_count
            pass_stable: list[NodeCandidate] = []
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
                        async def _probe_and_report(cand: NodeCandidate, port: int) -> None:
                            nonlocal completed_count
                            t_stab = time.perf_counter()
                            is_rotating, ip1, ip2 = False, "", ""
                            try:
                                is_rotating, ip1, ip2 = await self._check_node_stability(sem, port)
                            except Exception as err:
                                logger.debug(
                                    "Stability %s test exception for %s: %s",
                                    round_label,
                                    cand.node_id,
                                    err,
                                )
                            elapsed_ms = round((time.perf_counter() - t_stab) * 1000.0, 1)

                            ipv6_ip = ""
                            if self.drop_ipv6:
                                for candidate_ip in (ip1, ip2, cand.exit_ip or ""):
                                    if self._is_ipv6(candidate_ip):
                                        ipv6_ip = candidate_ip
                                        break

                            if not is_rotating and not ipv6_ip and cand.exit_ip and ip1 and cand.exit_ip != ip1:
                                logger.info(
                                    "Exit IP changed across rounds for %s: was %s, now %s",
                                    cand.node_id,
                                    cand.exit_ip,
                                    ip1,
                                )
                                is_rotating = True
                                ip2 = ip1
                                ip1 = cand.exit_ip

                            if ip1 and not cand.exit_ip:
                                cand.exit_ip = ip1

                            unresolved = False
                            reason = ""
                            blacklisted_now = False

                            async with counter_lock:
                                completed_count += 1
                                curr_completed = completed_count

                                if ipv6_ip:
                                    unresolved = True
                                    reason = f"IPv6 Exit IP: {ipv6_ip}"
                                    logger.info("Dropped IPv6 candidate %s: %s", cand.node_id, ipv6_ip)
                                    cand.is_dead = True
                                    if self.auto_blacklist:
                                        append_to_blacklist(
                                            ctx.config.paths.blacklist_file,
                                            cand.node,
                                            reason=reason,
                                            db=ctx.db,
                                        )
                                        blacklisted_now = True
                                elif is_rotating:
                                    reason = f"Rotating Exit IP: {ip1} -> {ip2}"
                                    logger.info(
                                        "Detected rotating proxy %s: %s -> %s",
                                        cand.node_id,
                                        ip1,
                                        ip2,
                                    )
                                    cand.is_dead = True
                                    if self.auto_blacklist:
                                        append_to_blacklist(
                                            ctx.config.paths.blacklist_file,
                                            cand.node,
                                            reason=reason,
                                            db=ctx.db,
                                        )
                                        blacklisted_now = True
                                elif not ip1 or not ip2:
                                    unresolved = True
                                    reason = f"Exit IP probe incomplete (ip1={ip1 or 'none'}, ip2={ip2 or 'none'})"
                                    if not is_final_pass:
                                        pass_unverified.append(cand)
                                    elif self.drop_unresolved:
                                        cand.is_dead = True
                                        logger.info(
                                            "Candidate %s dropped: exit IP could not be verified (ip1='%s', ip2='%s')",
                                            cand.node_id,
                                            ip1,
                                            ip2,
                                        )
                                    else:
                                        pass_stable.append(cand)
                                else:
                                    pass_stable.append(cand)

                            ctx.event_bus.publish(
                                StabilityProgress(
                                    completed=curr_completed,
                                    total=progress_total,
                                    node_id=cand.node_id,
                                    is_rotating=is_rotating,
                                    ip1=ip1,
                                    ip2=ip2,
                                    unresolved=unresolved,
                                    probes=self.probes,
                                    interval_sec=self.interval_sec,
                                    reason=reason,
                                    pass_num=pass_num,
                                    elapsed_ms=elapsed_ms,
                                    auto_blacklisted=blacklisted_now,
                                )
                            )

                        tasks = [
                            _probe_and_report(cand, port_map[cand.node_id])
                            for cand in batch
                            if cand.node_id in port_map
                        ]
                        await asyncio.gather(*tasks, return_exceptions=True)
                except Exception as batch_err:
                    logger.error("Stability batch failed to launch Xray core: %s", batch_err)
                    ctx.event_bus.publish(
                        StageDiagnostic(
                            stage_name=self.stage_name,
                            severity="error",
                            title=f"Xray Batch {batch_idx}/{total_batches} Startup Failure",
                            detail=f"Stability batch ({len(batch)} nodes) failed in {round_label}.",
                            error=str(batch_err),
                            target=f"batch_{batch_idx} (ports {ctx.config.xray.base_socks_port}+, binary: {ctx.xray_binary})",
                            affected_count=len(batch),
                        )
                    )
                    for cand in batch:
                        if not is_final_pass:
                            pass_unverified.append(cand)
                        elif self.drop_unresolved:
                            cand.is_dead = True
                        else:
                            pass_stable.append(cand)
                        async with counter_lock:
                            completed_count += 1
                            curr_c = completed_count
                        ctx.event_bus.publish(
                            StabilityProgress(
                                completed=curr_c,
                                total=progress_total,
                                node_id=cand.node_id,
                                is_rotating=False,
                                ip1="",
                                ip2="",
                                unresolved=True,
                                probes=self.probes,
                                interval_sec=self.interval_sec,
                                reason=f"Batch startup error: {batch_err}",
                                pass_num=pass_num,
                            )
                        )

            return pass_stable, pass_unverified

        stable_pass1: list[NodeCandidate] = []
        unverified_pass1: list[NodeCandidate] = []
        if needs_probe:
            stable_pass1, unverified_pass1 = await _probe_pool(
                needs_probe,
                is_final_pass=(not self.two_pass),
                round_label="Round 1",
                pass_num=1,
            )

        stable_pass2: list[NodeCandidate] = []
        if self.two_pass and unverified_pass1:
            logger.info(
                "IPStabilityStage: Round 1 complete with %d unresolved candidate(s). Starting Round 2 retry...",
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
            stable_pass2, _ = await _probe_pool(
                unverified_pass1,
                is_final_pass=True,
                round_label="Round 2",
                pass_num=2,
            )

        surviving_ids = {c.node_id for c in stable_pass1} | {c.node_id for c in stable_pass2}
        ctx.candidates = [c for c in ctx.candidates if c.node_id in surviving_ids]

        dropped_count = total_items - len(ctx.candidates)
        logger.info(
            "IPStabilityStage completed: %d stable nodes retained, %d nodes dropped.",
            len(ctx.candidates),
            dropped_count,
        )
        return ctx