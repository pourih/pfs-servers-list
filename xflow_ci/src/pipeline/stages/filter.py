"""Filter stage: deduplication, blacklist matching, protocol exclusion, and validity checks."""
from __future__ import annotations

import logging
from typing import Any

from src.core.config_builder import is_node_valid_for_xray
from src.events.models import FilterBreakdown
from src.parser.fingerprint import BlacklistMatcher, generate_endpoint_key
from src.pipeline.base import Stage, register_stage
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)


@register_stage("filter")
class FilterStage(Stage):
    """
    Applies configurable filtering rules to candidates:
    - Deduplication by canonical fingerprint, endpoint (addr:port), or exit IP
    - Blacklist filtering from file
    - Dropping dead nodes marked from database
    - Strict Xray config validity check
    - Protocol whitelisting/blacklisting
    """

    stage_name = "filter"

    def __init__(
        self,
        dedup_by: str | None = "fingerprint",
        apply_blacklist: bool = True,
        drop_dead: bool = False,
        require_valid_xray: bool = True,
        exclude_protocols: list[str] | None = None,
        **extra_params: Any,
    ) -> None:
        super().__init__(**extra_params)
        self.dedup_by = dedup_by.lower() if dedup_by else None
        self.apply_blacklist = apply_blacklist
        self.drop_dead = drop_dead
        self.require_valid_xray = require_valid_xray
        self.exclude_protocols = {p.lower() for p in (exclude_protocols or [])}

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        initial_count = len(ctx.candidates)
        blacklist_matcher: BlacklistMatcher | None = None
        if self.apply_blacklist and ctx.config.paths.blacklist_file.is_file():
            blacklist_matcher = BlacklistMatcher(ctx.config.paths.blacklist_file)

        drop_reasons: dict[str, int] = {
            "excluded_protocol": 0,
            "marked_dead": 0,
            "blacklisted": 0,
            "invalid_xray": 0,
            "duplicate": 0,
        }
        sample_errors: list[str] = []

        filtered: list[NodeCandidate] = []

        # Step 1: Base filtering (validity, blacklist, dead, protocol)
        for cand in ctx.candidates:
            # 1. Check protocol exclusion
            proto = (getattr(cand.node, "protocol", "") or "").lower()
            if proto in self.exclude_protocols:
                drop_reasons["excluded_protocol"] += 1
                logger.debug("Dropped node %s: excluded protocol '%s'", cand.node_id, proto)
                continue

            # 2. Check dead status
            if self.drop_dead and cand.is_dead:
                drop_reasons["marked_dead"] += 1
                logger.debug("Dropped node %s: marked as dead", cand.node_id)
                continue

            # 3. Check blacklist
            if blacklist_matcher and blacklist_matcher.is_blacklisted(cand.node):
                drop_reasons["blacklisted"] += 1
                logger.debug("Dropped node %s: blacklisted", cand.node_id)
                continue

            # 4. Check Xray validity
            if self.require_valid_xray:
                is_valid, reason = is_node_valid_for_xray(cand.node)
                if not is_valid:
                    drop_reasons["invalid_xray"] += 1
                    if len(sample_errors) < 5:
                        addr = getattr(cand.node, "address", "")
                        port = getattr(cand.node, "port", "")
                        sample_errors.append(f"{cand.node_id[:8]} ({proto} {addr}:{port}): {reason}")
                    logger.debug("Dropped node %s: invalid for xray core (%s)", cand.node_id, reason)
                    continue

            filtered.append(cand)

        pre_dedup_count = len(filtered)

        # Step 2: Deduplication
        if self.dedup_by == "fingerprint":
            seen_ids: set[str] = set()
            deduped: list[NodeCandidate] = []
            for cand in filtered:
                nid = cand.node_id
                if nid not in seen_ids:
                    seen_ids.add(nid)
                    deduped.append(cand)
            filtered = deduped
            drop_reasons["duplicate"] = pre_dedup_count - len(filtered)

        elif self.dedup_by == "addr_port":
            seen_endpoints: set[str] = set()
            deduped: list[NodeCandidate] = []
            for cand in filtered:
                ep = generate_endpoint_key(cand.node)
                if ep not in seen_endpoints:
                    seen_endpoints.add(ep)
                    deduped.append(cand)
            filtered = deduped
            drop_reasons["duplicate"] = pre_dedup_count - len(filtered)

        elif self.dedup_by == "exit_ip":
            # Group by exit IP, keeping the lowest-latency candidate per exit IP.
            # Nodes with no exit IP resolved are preserved.
            best_by_ip: dict[str, NodeCandidate] = {}
            no_ip: list[NodeCandidate] = []

            for cand in filtered:
                if not cand.exit_ip:
                    no_ip.append(cand)
                    continue

                existing = best_by_ip.get(cand.exit_ip)
                if existing is None:
                    best_by_ip[cand.exit_ip] = cand
                else:
                    cand_lat = cand.latency_ms if cand.latency_ms is not None else float("inf")
                    exist_lat = existing.latency_ms if existing.latency_ms is not None else float("inf")
                    if cand_lat < exist_lat:
                        best_by_ip[cand.exit_ip] = cand

            filtered = list(best_by_ip.values()) + no_ip
            drop_reasons["duplicate"] = pre_dedup_count - len(filtered)

        ctx.candidates = filtered
        retained_count = len(ctx.candidates)
        dropped_count = initial_count - retained_count
        active_reasons = {k: v for k, v in drop_reasons.items() if v > 0}

        ctx.event_bus.publish(
            FilterBreakdown(
                stage_name=getattr(self, "label", None) or self.stage_name,
                total_in=initial_count,
                retained=retained_count,
                dropped=dropped_count,
                reasons=active_reasons,
                dedup_by=self.dedup_by,
                sample_errors=sample_errors,
            )
        )

        logger.info(
            "FilterStage completed: retained %d of %d candidates (dedup_by=%s, drops=%s).",
            retained_count,
            initial_count,
            self.dedup_by,
            active_reasons,
        )
        return ctx
