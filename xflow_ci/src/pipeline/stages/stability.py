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
from src.pipeline.base import Stage, register_stage, run_xray_batches
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)
DEFAULT_IP_SERVICES = [
    "https://cloudflare.com/cdn-cgi/trace",
    "https://api.ipify.org?format=json",
    "https://get.geojs.io/v1/ip.json",
]


@register_stage("ip_stability")
class IPStabilityStage(Stage):
    """Detects rotating proxies via multi-probe exit IP checks, optional IPv6 drop, and two-pass retry."""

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
            or bool(extra_params.get("retry_unverified"))
            or bool(extra_params.get("two_rounds"))
        )

    @staticmethod
    def _is_ipv6(ip_str: str) -> bool:
        try:
            return bool(ip_str) and ipaddress.ip_address(ip_str.strip()).version == 6
        except ValueError:
            return False

    async def _fetch_current_ip(self, proxy_url: str) -> str:
        """Query public IP echo services through the SOCKS5 proxy."""
        headers = {"User-Agent": "curl/8.5.0", "Connection": "close"}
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
            except Exception:
                continue
        return ""

    async def _check_node_stability(self, sem: asyncio.Semaphore, port: int) -> tuple[bool, str, str]:
        """Probe exit IP multiple times separated by interval_sec and return (is_rotating, ip1, ip2)."""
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
            except Exception:
                return False, first_ip, last_ip

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        if not ctx.candidates:
            return ctx

        total_items = len(ctx.candidates)
        completed = 0
        lock = asyncio.Lock()
        needs_probe: list[NodeCandidate] = []

        for cand in ctx.candidates:
            if self.drop_ipv6 and self._is_ipv6(cand.exit_ip or ""):
                completed += 1
                cand.is_dead = True
                reason = f"IPv6 Exit IP: {cand.exit_ip}"
                bl_now = False
                if self.auto_blacklist:
                    append_to_blacklist(ctx.config.paths.blacklist_file, cand.node, reason=reason, db=ctx.db)
                    bl_now = True
                ctx.event_bus.publish(StabilityProgress(
                    completed=completed,
                    total=total_items,
                    node_id=cand.node_id,
                    ip1=cand.exit_ip or "",
                    unresolved=True,
                    probes=self.probes,
                    interval_sec=self.interval_sec,
                    reason=reason,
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
            pass_stable: list[NodeCandidate] = []
            pass_unv: list[NodeCandidate] = []

            async def _worker(cand: NodeCandidate, port: int, sem: asyncio.Semaphore, b_idx: int, total_b: int) -> None:
                nonlocal completed
                t0 = time.perf_counter()
                is_rot, ip1, ip2 = False, "", ""
                try:
                    is_rot, ip1, ip2 = await self._check_node_stability(sem, port)
                except Exception as err:
                    logger.debug("Stability probe error for %s: %s", cand.node_id, err)

                ipv6_ip = next(
                    (ip for ip in (ip1, ip2, cand.exit_ip or "") if self.drop_ipv6 and self._is_ipv6(ip)),
                    "",
                )
                if not is_rot and not ipv6_ip and cand.exit_ip and ip1 and cand.exit_ip != ip1:
                    is_rot = True
                    ip2 = ip1
                    ip1 = cand.exit_ip

                unres = (not ip1 or not ip2) and not is_rot and not ipv6_ip
                bl_now = False
                reason = ""
                if is_rot:
                    reason = f"Rotating Exit IP: {ip1} -> {ip2}"
                elif ipv6_ip:
                    reason = f"IPv6 Exit IP: {ipv6_ip}"
                elif unres:
                    reason = "Unresolved exit IP during stability probe"

                async with lock:
                    completed += 1
                    curr_c = completed
                    if is_rot or ipv6_ip:
                        cand.is_dead = True
                        if self.auto_blacklist:
                            append_to_blacklist(ctx.config.paths.blacklist_file, cand.node, reason=reason, db=ctx.db)
                            bl_now = True
                    elif unres:
                        if not is_final:
                            pass_unv.append(cand)
                        elif self.drop_unresolved:
                            cand.is_dead = True
                        else:
                            pass_stable.append(cand)
                    else:
                        cand.exit_ip = ip1
                        pass_stable.append(cand)

                ctx.event_bus.publish(StabilityProgress(
                    completed=curr_c,
                    total=total_items,
                    node_id=cand.node_id,
                    is_rotating=is_rot,
                    ip1=ip1 or ipv6_ip,
                    ip2=ip2,
                    unresolved=unres or bool(ipv6_ip),
                    probes=self.probes,
                    interval_sec=self.interval_sec,
                    reason=reason,
                    pass_num=pass_num,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                    auto_blacklisted=bl_now,
                ))

            async def _on_err(batch: list[NodeCandidate], b_idx: int, total_b: int, err: Exception) -> None:
                nonlocal completed
                for cand in batch:
                    if not is_final:
                        pass_unv.append(cand)
                    elif self.drop_unresolved:
                        cand.is_dead = True
                    else:
                        pass_stable.append(cand)
                    async with lock:
                        completed += 1
                        curr_c = completed
                    ctx.event_bus.publish(StabilityProgress(
                        completed=curr_c,
                        total=total_items,
                        node_id=cand.node_id,
                        unresolved=True,
                        probes=self.probes,
                        interval_sec=self.interval_sec,
                        reason=f"Batch startup error: {err}",
                        pass_num=pass_num,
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
            return pass_stable, pass_unv

        s1, u1 = await _probe_pool(needs_probe, is_final=(not self.two_pass), pass_num=1) if needs_probe else ([], [])
        s2: list[NodeCandidate] = []
        if self.two_pass and u1:
            total_items += len(u1)
            ctx.event_bus.publish(StageDiagnostic(
                stage_name=self.stage_name,
                severity="info",
                title="Round 2 Retry",
                detail=f"Retrying {len(u1)} unresolved candidate(s) in Round 2.",
                affected_count=len(u1),
            ))
            s2, _ = await _probe_pool(u1, is_final=True, pass_num=2)

        ctx.candidates = s1 + s2
        return ctx
