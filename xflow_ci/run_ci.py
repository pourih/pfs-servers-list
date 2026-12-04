"""GitHub Actions non-TTY entrypoint for xFlowOnline CI pipelines."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
from pathlib import Path
import sys
import time
from typing import Any, Sequence

from rich.console import Console
from rich.panel import Panel

# Ensure xflow_ci/ is importable even when invoked from the repository root.
XFLOW_CI_ROOT = Path(__file__).resolve().parent
if str(XFLOW_CI_ROOT) not in sys.path:
    sys.path.insert(0, str(XFLOW_CI_ROOT))

from hygiene_filter import HygieneFeedError, HygieneFilterResult, apply_hygiene_filter

from src.cli.capabilities import configure_console_encoding, create_console
from src.cli.logging_bridge import cli_logging_bridge
from src.cli.presenter import CIEventSubscriber, write_github_step_summary
from src.cli.redaction import redact_text
from src.core.binary_manager import BinaryManager
from src.core.config import PROJECT_ROOT, load_config
from src.data.db import Database
from src.events.bus import EventBus
from src.events.models import BinaryStatus
from src.pipeline.context import PipelineContext
from src.pipeline.engine import PipelineEngine

logger = logging.getLogger("xflow_ci")

DEFAULT_WORKFLOWS_DIR = PROJECT_ROOT / "workflows"


def resolve_workflow_path(
    name_or_path: str,
    workflows_dir: Path | str | None = None,
) -> Path:
    """Resolve a workflow name (e.g. 'scratch') or YAML path to an existing file."""
    direct = Path(name_or_path)
    if direct.is_file():
        return direct

    base = Path(workflows_dir) if workflows_dir is not None else DEFAULT_WORKFLOWS_DIR
    candidates = [
        base / name_or_path,
        base / f"{name_or_path}.yaml",
        base / f"{name_or_path}.yml",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand

    raise FileNotFoundError(
        f"Workflow '{name_or_path}' could not be found in '{base}' or as a direct YAML path."
    )


def _is_publishing_workflow(workflow_name: str, stages: list[Any]) -> bool:
    """Return True if the workflow exports a candidate node list intended for xflow.txt."""
    if workflow_name.strip().lower() == "subrank":
        return False
    for stage in stages:
        if stage.stage == "export":
            target = stage.params.get("target_file")
            if target is not None and str(target).strip() != "":
                return True
    return False


def _checkpoint_and_close_db(db: Database | None) -> None:
    """Flush SQLite WAL frames cleanly into the primary DB file before closing."""
    if db is None:
        return
    try:
        get_conn = getattr(db, "_get_connection", None)
        if callable(get_conn):
            with get_conn() as conn:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    except Exception as err:
        logger.warning("SQLite WAL checkpoint warning before close: %s", redact_text(str(err)))
    finally:
        try:
            db.close()
        except Exception as err:
            logger.warning("SQLite close warning: %s", redact_text(str(err)))


def _write_meta_json(meta_path: Path, meta: dict[str, Any]) -> None:
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    meta_path.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _blacklist_entry_key(line: str) -> str:
    """Normalize a blacklist line to its IP/domain/node_id deduplication key."""
    return line.split("#", 1)[0].strip().lower().strip("[]")


def _snapshot_blacklist_keys(blacklist_path: Path) -> set[str]:
    """Capture normalized blacklist keys present before workflow execution."""
    if not blacklist_path.is_file():
        return set()
    keys: set[str] = set()
    for line in blacklist_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        key = _blacklist_entry_key(line)
        if key:
            keys.add(key)
    return keys


def _write_blacklist_additions(
    blacklist_path: Path,
    pre_keys: set[str],
    out_path: Path,
) -> list[str]:
    """Diff post-run blacklist.txt against pre-run keys and write newly added lines."""
    if not blacklist_path.is_file():
        return []
    added: list[str] = []
    seen_new: set[str] = set()
    for line in blacklist_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        key = _blacklist_entry_key(stripped)
        if key and key not in pre_keys and key not in seen_new:
            added.append(stripped)
            seen_new.add(key)
    if added:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text("\n".join(added) + "\n", encoding="utf-8", newline="\n")
    return added


def _render_hygiene_console(console: Console, res: HygieneFilterResult) -> None:
    """Print post-export hygiene filter stats and drop reasons to the CI console."""
    lines = [
        (
            f"Input: {res.input_count} | Hard-dropped: {res.hard_dropped_count} | "
            f"Cap-pruned: {res.cap_pruned_count} | Warned: {res.warned_count} | "
            f"Surviving (xflow.txt): {res.surviving_count} | Blacklist +{res.blacklist_added_count}"
        )
    ]
    if res.hard_drop_reasons:
        reasons_str = ", ".join(f"{k}={v}" for k, v in sorted(res.hard_drop_reasons.items()))
        lines.append(f"Hard-drop reasons: {reasons_str}")
    if res.warning_tag_counts:
        tags_str = ", ".join(f"[{k}]={v}" for k, v in sorted(res.warning_tag_counts.items()))
        lines.append(f"Warning tags: {tags_str}")
    console.print(Panel("\n".join(lines), title="Hygiene Filter Summary", border_style="cyan"))


def _append_hygiene_step_summary(summary_path: str | Path | None, meta: dict[str, Any]) -> None:
    """Append hygiene filter breakdown to GitHub Actions Step Summary if present."""
    hf = meta.get("hygiene_filter")
    if not summary_path or not isinstance(hf, dict):
        return
    try:
        target = Path(summary_path)
        md = [
            "",
            "### Hygiene Filter Summary",
            f"- **Input:** {hf.get('input_count', 0)} -> **Published (`xflow.txt`):** {hf.get('surviving_count', 0)}",
            f"- **Hard-dropped:** {hf.get('hard_dropped_count', 0)} | **Cap-pruned:** {hf.get('cap_pruned_count', 0)} | **Warned:** {hf.get('warned_count', 0)} | **Blacklist added:** {hf.get('blacklist_added_count', 0)}",
        ]
        reasons = hf.get("hard_drop_reasons") or {}
        if reasons:
            md.append("- **Hard-drop reasons:** " + ", ".join(f"`{k}` ({v})" for k, v in sorted(reasons.items())))
        tags = hf.get("warning_tag_counts") or {}
        if tags:
            md.append("- **Warning tags:** " + ", ".join(f"`[{k}]` ({v})" for k, v in sorted(tags.items())))
        with target.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(md) + "\n")
    except Exception:
        pass


async def execute_ci_run(
    workflow_name: str = "scratch",
    min_nodes: int = 1,
    config_path: str | Path | None = None,
    summary_path: str | Path | None = None,
    meta_out: str | Path | None = None,
    console: Console | None = None,
    err_console: Console | None = None,
) -> tuple[int, dict[str, Any]]:
    """Execute an xFlowOnline CI workflow end-to-end and persist run metadata and step summary."""
    configure_console_encoding()
    out_console = console if console is not None else create_console(stderr=False)
    err_con = err_console if err_console is not None else create_console(stderr=True)
    presenter = CIEventSubscriber(console=out_console, err_console=err_con, github_commands=True)

    resolved_summary: str | Path | None = (
        summary_path if summary_path is not None else (os.environ.get("GITHUB_STEP_SUMMARY") or None)
    )
    t_start = time.perf_counter()

    meta: dict[str, Any] = {
        "workflow": workflow_name,
        "status": "failed",
        "elapsed_sec": 0.0,
        "surviving_count": 0,
        "min_nodes": max(0, int(min_nodes)),
        "is_publishing_workflow": workflow_name.strip().lower() != "subrank",
        "publish_output": False,
        "output_file": None,
        "csv_file": None,
        "blacklist_additions_count": 0,
        "blacklist_additions_file": None,
        "geo_rate_limited": 0,
        "greynoise_rate_limited": 0,
    }

    try:
        cfg = load_config(config_path)
        cfg.ensure_dirs()
        pre_blacklist_keys = _snapshot_blacklist_keys(cfg.paths.blacklist_file)
        wf_path = resolve_workflow_path(workflow_name, workflows_dir=cfg.base_dir / "workflows")
        if not wf_path.is_file():
            wf_path = resolve_workflow_path(workflow_name)
        workflow_def = PipelineEngine.load_workflow(wf_path)
        stages = workflow_def.get_stages()
        meta["workflow"] = workflow_def.name
        meta["is_publishing_workflow"] = _is_publishing_workflow(workflow_def.name, stages)
    except Exception as err:
        meta["elapsed_sec"] = round(time.perf_counter() - t_start, 2)
        presenter.render_cli_error(err, context="workflow/configuration startup")
        if meta_out is not None:
            meta_target = Path(meta_out)
        else:
            meta_target = PROJECT_ROOT / "results" / "run_meta.json"
        _write_meta_json(meta_target, meta)
        write_github_step_summary(resolved_summary, None, meta, presenter)
        return 1, meta

    meta_target = (
        Path(meta_out)
        if meta_out is not None
        else (cfg.paths.results_dir / "run_meta.json")
    )

    bus = EventBus()
    presenter.attach(bus)

    bin_manager = BinaryManager(bin_dir=cfg.paths.bin_dir)

    def _on_binary_status(status: str, message: str, event_meta: dict[str, Any]) -> None:
        bus.publish(
            BinaryStatus(
                status=status,
                binary_path=str(event_meta.get("binary_path", "")),
                asset_name=str(event_meta.get("asset_name", "")),
                source_url=str(event_meta.get("source_url", "")),
                error=event_meta.get("error"),
            )
        )

    try:
        xray_binary = bin_manager.ensure_binary(status_callback=_on_binary_status)
    except Exception as err:
        meta["elapsed_sec"] = round(time.perf_counter() - t_start, 2)
        presenter.render_cli_error(err, context="Xray core binary acquisition")
        _write_meta_json(meta_target, meta)
        write_github_step_summary(resolved_summary, None, meta, presenter)
        return 1, meta

    presenter.render_startup_context(
        workflow_name=workflow_def.name,
        description=workflow_def.description,
        config_path=config_path,
        config=cfg,
        stages=stages,
        xray_binary=xray_binary,
    )

    db: Database | None = None
    ctx: PipelineContext | None = None
    exit_code = 1

    try:
        db = Database(cfg.paths.database_path)
    except Exception as err:
        meta["elapsed_sec"] = round(time.perf_counter() - t_start, 2)
        presenter.render_cli_error(err, context="SQLite database initialization")
        _write_meta_json(meta_target, meta)
        write_github_step_summary(resolved_summary, None, meta, presenter)
        return 1, meta

    try:
        engine = PipelineEngine(
            config=cfg,
            db=db,
            event_bus=bus,
            xray_binary=xray_binary,
        )

        with cli_logging_bridge(console=out_console, err_console=err_con):
            try:
                ctx = await engine.run_workflow(workflow_def)
                exit_code = 0
            except (KeyboardInterrupt, asyncio.CancelledError):
                elapsed = round(time.perf_counter() - t_start, 2)
                meta["status"] = "interrupted"
                meta["elapsed_sec"] = elapsed
                ctx = engine.active_context
                presenter.on_interrupted(ctx=ctx, elapsed_sec=elapsed)
                exit_code = 130
            except Exception as err:
                elapsed = round(time.perf_counter() - t_start, 2)
                meta["status"] = "failed"
                meta["elapsed_sec"] = elapsed
                ctx = engine.active_context
                if ctx is None:
                    presenter.render_cli_error(err, context=f"workflow '{workflow_def.name}'")
                else:
                    presenter.close()
                    presenter.emit_error(f"Workflow '{workflow_def.name}' failed: {redact_text(str(err))}")
                    if ctx.candidates or ctx.source_scores:
                        presenter.render_final_summary(ctx, elapsed_sec=elapsed, interrupted=True)
                exit_code = 1

        hygiene_res: HygieneFilterResult | None = None
        if exit_code == 0 and ctx is not None:
            elapsed = round(time.perf_counter() - t_start, 2)
            meta["elapsed_sec"] = elapsed
            meta["surviving_count"] = len(ctx.candidates)
            meta["geo_rate_limited"] = int(
                ctx.metadata.get("geo_rate_limited", presenter.geo_rate_limited) or 0
            )
            meta["greynoise_rate_limited"] = int(
                ctx.metadata.get("greynoise_rate_limited", presenter.greynoise_rate_limited) or 0
            )
            exported_file = presenter.export_info.get("target_file")
            csv_file = presenter.export_info.get("csv_file")
            meta["output_file"] = exported_file
            meta["csv_file"] = csv_file

            if meta["is_publishing_workflow"]:
                out_exists = bool(exported_file) and Path(str(exported_file)).is_file()
                if out_exists:
                    rules_path = cfg.base_dir / "data" / "hygiene_rules.yaml"
                    try:
                        hygiene_res = apply_hygiene_filter(
                            candidate_file=Path(str(exported_file)),
                            rules_path=rules_path,
                            blacklist_file=cfg.paths.blacklist_file,
                            base_dir=cfg.base_dir,
                            db_path=cfg.paths.database_path,
                            ctx_candidates=ctx.candidates,
                        )
                        meta["surviving_count"] = hygiene_res.surviving_count
                        meta["hygiene_filter"] = hygiene_res.to_meta_dict()
                    except HygieneFeedError as err:
                        meta["status"] = "failed"
                        meta["publish_output"] = False
                        presenter.emit_error(f"Hygiene filter aborted: {redact_text(str(err))}")
                        exit_code = 1

                if exit_code == 0:
                    surviving = int(meta["surviving_count"])
                    if surviving >= meta["min_nodes"] and out_exists:
                        meta["status"] = "success"
                        meta["publish_output"] = True
                    else:
                        meta["status"] = "empty"
                        meta["publish_output"] = False
                        presenter.emit_warning(
                            f"Surviving count ({surviving}) is below --min-nodes={meta['min_nodes']}; "
                            "skipping xflow.txt update to preserve last known good snapshot."
                        )
                else:
                    meta["publish_output"] = False
            else:
                # Non-publishing workflows (such as subrank) succeed without updating xflow.txt.
                meta["status"] = "success"
                meta["publish_output"] = False

            if exit_code == 0:
                presenter.render_final_summary(ctx, elapsed_sec=elapsed, interrupted=False)
                if hygiene_res is not None:
                    _render_hygiene_console(out_console, hygiene_res)
        elif ctx is not None:
            meta["surviving_count"] = len(ctx.candidates)
            meta["geo_rate_limited"] = int(
                ctx.metadata.get("geo_rate_limited", presenter.geo_rate_limited) or 0
            )
            meta["greynoise_rate_limited"] = int(
                ctx.metadata.get("greynoise_rate_limited", presenter.greynoise_rate_limited) or 0
            )
    finally:
        presenter.close()
        _checkpoint_and_close_db(db)
        additions_path = cfg.paths.results_dir / "blacklist_additions.txt"
        added_blacklist = _write_blacklist_additions(
            cfg.paths.blacklist_file, pre_blacklist_keys, additions_path
        )
        meta["blacklist_additions_count"] = len(added_blacklist)
        meta["blacklist_additions_file"] = str(additions_path) if added_blacklist else None
        _write_meta_json(meta_target, meta)
        write_github_step_summary(resolved_summary, ctx, meta, presenter)
        _append_hygiene_step_summary(resolved_summary, meta)

    return exit_code, meta


def build_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for run_ci.py."""
    parser = argparse.ArgumentParser(
        prog="run_ci.py",
        description="Execute an xFlowOnline CI workflow in GitHub Actions.",
    )
    parser.add_argument(
        "--workflow",
        default="scratch",
        help="Workflow preset name in xflow_ci/workflows/ or path to YAML file (default: scratch).",
    )
    parser.add_argument(
        "--min-nodes",
        type=int,
        default=1,
        help="Minimum surviving nodes required before publishing to xflow.txt (default: 1).",
    )
    parser.add_argument(
        "-c",
        "--config",
        default=None,
        help="Optional path to custom config.yaml (defaults to xflow_ci/config.yaml).",
    )
    parser.add_argument(
        "--summary-path",
        default=None,
        help="Optional Markdown summary output file (defaults to $GITHUB_STEP_SUMMARY).",
    )
    parser.add_argument(
        "--meta-out",
        default=None,
        help="Optional JSON run metadata output path (defaults to xflow_ci/results/run_meta.json).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Synchronous CLI entrypoint."""
    args = build_parser().parse_args(argv)
    exit_code, _ = asyncio.run(
        execute_ci_run(
            workflow_name=args.workflow,
            min_nodes=args.min_nodes,
            config_path=args.config,
            summary_path=args.summary_path,
            meta_out=args.meta_out,
        )
    )
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
