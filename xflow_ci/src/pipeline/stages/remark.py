"""Remark stage: custom templated node remark formatting and URI re-serialization."""
from __future__ import annotations

import logging
from typing import Any

from src.events.models import StageDiagnostic
from src.geo.ip_lookup import clean_isp_name, country_code_to_flag
from src.parser.uri_parser import serialize_uri
from src.pipeline.base import Stage, register_stage
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)

_DEMOTED_WARNING_TAGS = frozenset({"proxy", "unverified"})


@register_stage("remark")
class RemarkStage(Stage):
    """
    Standardizes node remarks using a customizable format template.
    Re-serializes node share URIs (handling Base64 VMess JSON, URL-encoded fragments, etc.).
    """

    stage_name = "remark"

    def __init__(
        self,
        template: str = "{prefix}-{seq_id:04d} | {flag} {cc} | {isp} | {score}pts",
        sync_to_db: bool = True,
        **extra_params: Any,
    ) -> None:
        super().__init__(**extra_params)
        self.template = template
        self.sync_to_db = sync_to_db

    def _format_remark(self, cand: NodeCandidate, prefix: str) -> str:
        """Format candidate remark according to template variables."""
        is_demoted = any(tag in _DEMOTED_WARNING_TAGS for tag in (cand.hygiene_warnings or ()))
        values: dict[str, Any] = {
            "prefix": prefix,
            "seq_id": cand.seq_id if cand.seq_id is not None else 0,
            "flag": country_code_to_flag(cand.country_code),
            "cc": (cand.country_code or "XX").upper(),
            "google_cc": (cand.google_country or cand.country_code or "XX").upper(),
            "isp": clean_isp_name(cand.isp or "Unknown"),
            "score": cand.cumulative_score or 0,
            "latency": (
                f"{round(cand.latency_ms)}ms"
                if cand.latency_ms is not None
                else "N/A"
            ),
            "speed": (
                f"{cand.speed_mbps:.1f}M"
                if cand.speed_mbps is not None
                else "N/A"
            ),
            "eff_speed": (
                f"{cand.effective_speed_mbps:.1f}M"
                if cand.effective_speed_mbps is not None
                else "N/A"
            ),
            "rank": (
                f"#{cand.tournament_rank}"
                if cand.tournament_rank is not None
                else ""
            ),
            "protocol": (cand.node.protocol or "").upper(),
            "warn": "⚠️" if is_demoted else "",
        }

        try:
            remark = self.template.format(**values).strip()
        except Exception as err:
            logger.warning("Remark template error: %s. Falling back to default format.", err)
            remark = (
                f"{prefix}-{values['seq_id']:04d} | "
                f"{values['flag']} {values['cc']} | "
                f"{values['isp']} | {values['score']}pts"
            )

        if is_demoted and "⚠️" not in remark:
            remark = f"⚠️ {remark}"

        return remark

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        prefix = ctx.config.general.node_prefix or "xflow"
        db_errors = 0

        for cand in ctx.candidates:
            new_remark = self._format_remark(cand, prefix)
            cand.node.remark = new_remark
            new_uri = serialize_uri(cand.node, new_remark=new_remark)
            cand.node.raw_uri = new_uri

            if self.sync_to_db:
                try:
                    with ctx.db._get_connection() as conn:
                        conn.execute(
                            "UPDATE nodes SET raw_uri = ? WHERE node_id = ?",
                            (new_uri, cand.node_id),
                        )
                except Exception as err:
                    db_errors += 1
                    logger.warning("DB remark update failed for %s: %s", cand.node_id, err)

        ctx.event_bus.publish(
            StageDiagnostic(
                stage_name=self.stage_name,
                severity="warning" if db_errors > 0 else "info",
                title="Remark Formatting Summary",
                detail=(
                    f"Formatted {len(ctx.candidates)} URI remark(s) using prefix '{prefix}'"
                    + (f" ({db_errors} DB sync error(s))" if db_errors else ".")
                ),
                affected_count=len(ctx.candidates),
            )
        )
        logger.info("RemarkStage completed: formatted %d node remarks.", len(ctx.candidates))
        return ctx
