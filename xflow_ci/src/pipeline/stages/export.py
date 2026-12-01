"""Export stage: persists results to text files, updates SQLite, and exports CSV reports."""
from __future__ import annotations

import csv
import logging
from pathlib import Path
from typing import Any

from src.events.models import ExportProgress
from src.pipeline.base import Stage, register_stage
from src.pipeline.context import PipelineContext

logger = logging.getLogger(__name__)


@register_stage("export")
class ExportStage(Stage):
    """
    Serializes pipeline results:
    - Writes verified share URIs line-by-line to target text file
    - Synchronizes final node candidates into SQLite
    - Optionally exports subrank benchmarking leaderboard to CSV
    """

    stage_name = "export"

    def __init__(
        self,
        target_file: str | None = "results/nodes_http.txt",
        sync_sqlite: bool = True,
        export_subrank_csv: str | None = None,
        **extra_params: Any,
    ) -> None:
        super().__init__(**extra_params)
        tf = target_file if target_file is not None else extra_params.get("to_file", "results/nodes_http.txt")
        if tf and str(tf).strip().lower() in ("null", "none", ""):
            tf = None
        self.target_file = tf
        self.sync_sqlite = sync_sqlite
        self.export_subrank_csv = export_subrank_csv

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        base_dir = Path(getattr(ctx.config, "base_dir", Path.cwd()))

        exported_count = 0
        sqlite_synced = 0
        sqlite_errors = 0
        csv_path_str: str | None = None
        csv_rows = 0

        # 1. Write candidate raw URIs to text file (if target_file is configured)
        out_path: Path | None = None
        if self.target_file:
            tf_str = str(self.target_file).strip()
            if tf_str == "output":
                out_path = Path(getattr(ctx.config.paths, "output_file", Path("data/output.txt")))
            elif tf_str == "input":
                out_path = Path(getattr(ctx.config.paths, "input_file", Path("data/input.txt")))
            else:
                out_path = Path(self.target_file)
                if not out_path.is_absolute():
                    out_path = base_dir / out_path
            out_path.parent.mkdir(parents=True, exist_ok=True)

            lines = [c.node.raw_uri for c in ctx.candidates if c.node and c.node.raw_uri]
            exported_count = len(lines)
            with open(out_path, "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(lines) + ("\n" if lines else ""))
            logger.info("Exported %d candidate node(s) to %s", len(lines), out_path)

        # 2. Synchronize candidates into SQLite
        if self.sync_sqlite:
            for cand in ctx.candidates:
                try:
                    ctx.db.upsert_node(cand.to_node_record())
                    sqlite_synced += 1
                except Exception as err:
                    sqlite_errors += 1
                    logger.warning("SQLite sync error for %s: %s", cand.node_id, err)
            logger.info("Synchronized %d candidates into database.", len(ctx.candidates))

        # 3. Export subrank leaderboard to CSV if specified
        if self.export_subrank_csv:
            csv_path = Path(self.export_subrank_csv)
            if not csv_path.is_absolute():
                csv_path = base_dir / csv_path
            csv_path.parent.mkdir(parents=True, exist_ok=True)
            leaderboard = ctx.db.get_subrank_leaderboard()
            csv_rows = len(leaderboard)
            csv_path_str = str(csv_path)

            with open(csv_path, "w", newline="", encoding="utf-8") as f:
                fieldnames = [
                    "source_url",
                    "network",
                    "total_tested",
                    "total_alive",
                    "avg_wilson_score",
                    "best_wilson_score",
                    "last_probe_time",
                ]
                writer = csv.DictWriter(f, fieldnames=fieldnames, lineterminator="\n")
                writer.writeheader()
                for row in leaderboard:
                    writer.writerow({k: row.get(k, "") for k in fieldnames})

            logger.info("Exported subrank leaderboard to CSV: %s", csv_path)

        ctx.event_bus.publish(
            ExportProgress(
                target_file=str(out_path) if out_path else None,
                exported_count=exported_count,
                sqlite_synced=sqlite_synced,
                sqlite_errors=sqlite_errors,
                csv_file=csv_path_str,
                csv_rows=csv_rows,
            )
        )

        return ctx
