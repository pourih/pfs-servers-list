"""CLI application entrypoint and parser for XrayFlow declarative workflows."""
from __future__ import annotations

import argparse
import asyncio
import logging
from pathlib import Path
import sys
import time
from typing import Any, Sequence
import yaml

from src.cli.capabilities import configure_console_encoding, create_console
from src.cli.logging_bridge import cli_logging_bridge
from src.cli.presenter import RichEventSubscriber
from src.core.binary_manager import BinaryManager
from src.core.config import PROJECT_ROOT, load_config
from src.data.db import Database
from src.events.bus import EventBus
from src.events.models import BinaryStatus
from src.pipeline.engine import PipelineEngine

logger = logging.getLogger("xrayflow")

DEFAULT_WORKFLOWS_DIR = PROJECT_ROOT / "workflows"

CLI_EXAMPLES = [
    "python3 xflow.py list",
    "python3 xflow.py run audit -c config.yaml",
    "python3 xflow.py run workflows/speed-test.yaml",
    "python3 xflow.py stats -c config.yaml",
    "python3 xflow.py clean-scores --input-only",
]


class XrayFlowArgumentParser(argparse.ArgumentParser):
    """ArgumentParser rendering actionable errors and valid examples on invalid usage."""

    def error(self, message: str) -> None:
        presenter = RichEventSubscriber(
            console=create_console(stderr=False),
            err_console=create_console(stderr=True),
        )
        presenter.render_cli_error(
            message,
            context="Invalid CLI argument or command syntax",
            examples=CLI_EXAMPLES,
        )
        self.exit(2)


def resolve_workflow_path(
    name_or_path: str,
    workflows_dir: Path | str | None = None,
) -> Path:
    """Resolve workflow name or path into an absolute or relative Path."""
    direct = Path(name_or_path)
    if direct.is_file():
        return direct

    base = Path(workflows_dir) if workflows_dir is not None else DEFAULT_WORKFLOWS_DIR
    candidates = [
        base / f"{name_or_path}.yaml",
        base / f"{name_or_path}.yml",
        base / name_or_path,
    ]
    for cand in candidates:
        if cand.is_file():
            return cand

    raise FileNotFoundError(
        f"Workflow '{name_or_path}' could not be found in '{base}' or as a file."
    )


async def execute_run_workflow(workflow_name: str, config_path: str | None = None) -> int:
    """Execute declarative workflow via PipelineEngine and present live progress."""
    console = create_console(stderr=False)
    err_console = create_console(stderr=True)
    presenter = RichEventSubscriber(console=console, err_console=err_console)

    try:
        cfg = load_config(config_path)
        cfg.ensure_dirs()
        workflow_file = resolve_workflow_path(workflow_name)
        workflow_def = PipelineEngine.load_workflow(workflow_file)
        stages = workflow_def.get_stages()
    except Exception as err:
        presenter.render_cli_error(
            err,
            context="workflow/configuration startup",
            examples=[
                "python3 xflow.py list",
                "python3 xflow.py run audit",
                "python3 xflow.py run workflows/scratch.yaml -c config.yaml",
            ],
        )
        return 1

    bus = EventBus()
    presenter.attach(bus)

    bin_manager = BinaryManager(bin_dir=cfg.paths.bin_dir)

    def _on_binary_status(status: str, message: str, meta: dict[str, Any]) -> None:
        bus.publish(
            BinaryStatus(
                status=status,
                binary_path=str(meta.get("binary_path", "")),
                asset_name=str(meta.get("asset_name", "")),
                source_url=str(meta.get("source_url", "")),
                error=meta.get("error"),
            )
        )

    try:
        xray_binary = bin_manager.ensure_binary(status_callback=_on_binary_status)
    except Exception as err:
        presenter.render_cli_error(
            err,
            context="Xray core binary acquisition",
            examples=["python3 xflow.py run audit -c config.yaml"],
        )
        return 1

    presenter.render_startup_context(
        workflow_name=workflow_def.name,
        description=workflow_def.description,
        config_path=config_path,
        config=cfg,
        stages=stages,
        xray_binary=xray_binary,
    )

    try:
        db = Database(cfg.paths.database_path)
    except Exception as err:
        presenter.render_cli_error(err, context="SQLite database initialization")
        return 1

    try:
        engine = PipelineEngine(
            config=cfg,
            db=db,
            event_bus=bus,
            xray_binary=xray_binary,
        )

        t0 = time.perf_counter()
        with cli_logging_bridge(console=console, err_console=err_console):
            try:
                ctx = await engine.run_workflow(workflow_def)
            except (KeyboardInterrupt, asyncio.CancelledError):
                elapsed = time.perf_counter() - t0
                presenter.on_interrupted(ctx=engine.active_context, elapsed_sec=elapsed)
                return 130
            except Exception as err:
                elapsed = time.perf_counter() - t0
                if engine.active_context is None:
                    presenter.render_cli_error(err, context=f"workflow '{workflow_def.name}'")
                elif engine.active_context.candidates or engine.active_context.source_scores:
                    presenter.console.print(
                        "[dim]Rendering partial results collected prior to failure...[/dim]"
                    )
                    presenter.render_final_summary(
                        engine.active_context, elapsed_sec=elapsed, interrupted=True
                    )
                return 1

        elapsed = time.perf_counter() - t0
        presenter.render_final_summary(ctx, elapsed_sec=elapsed)
        return 0
    finally:
        db.close()


def execute_stats(config_path: str | None = None) -> int:
    """Query SQLite storage and present database telemetry tables."""
    presenter = RichEventSubscriber(
        console=create_console(stderr=False),
        err_console=create_console(stderr=True),
    )
    try:
        cfg = load_config(config_path)
        cfg.ensure_dirs()
        with Database(cfg.paths.database_path) as db:
            stats = db.get_stats()
            leaderboard = db.get_subrank_leaderboard()
            top_nodes = db.get_active_nodes(limit=20)
    except Exception as err:
        presenter.render_cli_error(
            err,
            context="database stats query",
            examples=["python3 xflow.py stats -c config.yaml"],
        )
        return 1

    presenter.render_stats(stats, leaderboard, top_nodes)
    return 0


def execute_list(workflows_dir: str | Path | None = None) -> int:
    """List all available workflow preset files with their descriptions and stage chains."""
    w_dir = Path(workflows_dir) if workflows_dir is not None else DEFAULT_WORKFLOWS_DIR
    presenter = RichEventSubscriber(
        console=create_console(stderr=False),
        err_console=create_console(stderr=True),
    )

    if not w_dir.is_dir():
        presenter.render_cli_error(
            f"Workflows directory not found: {w_dir}",
            context="workflow listing",
            examples=["python3 xflow.py list", "python3 xflow.py list --dir workflows"],
        )
        return 1

    files = sorted(list(w_dir.glob("*.yaml")) + list(w_dir.glob("*.yml")))
    workflows: list[dict[str, Any]] = []
    for wf_path in files:
        entry: dict[str, Any] = {
            "name": wf_path.stem,
            "filename": wf_path.name,
            "stage_count": 0,
            "description": "",
            "stages": [],
            "error": None,
        }
        try:
            with open(wf_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
                wf_def = PipelineEngine.load_workflow(wf_path)
                stages = wf_def.get_stages()
                entry["name"] = data.get("name", wf_path.stem)
                entry["description"] = data.get("description", "")
                entry["stage_count"] = len(stages)
                entry["stages"] = [s.stage for s in stages]
        except Exception as err:
            entry["error"] = str(err)
        workflows.append(entry)

    presenter.render_workflows_table(workflows, w_dir)
    return 0


def execute_clean_scores(config_path: str | None = None, input_only: bool = False) -> int:
    """Reset cumulative scores to 0 for alive nodes in the database."""
    presenter = RichEventSubscriber(
        console=create_console(stderr=False),
        err_console=create_console(stderr=True),
    )

    try:
        cfg = load_config(config_path)
        cfg.ensure_dirs()
    except Exception as err:
        presenter.render_cli_error(err, context="config loading for clean-scores")
        return 1

    target_ids = None
    detail = "all alive nodes in database"
    if input_only:
        inp_file = cfg.paths.input_file
        if inp_file.is_file():
            from src.parser.uri_parser import extract_uris_from_text, parse_uri

            content = inp_file.read_text(encoding="utf-8", errors="ignore")
            uris = extract_uris_from_text(content)
            target_ids = []
            for u in uris:
                p = parse_uri(u)
                if p:
                    target_ids.append(p.node_id)
            detail = f"{len(target_ids)} node(s) from {inp_file}"
        else:
            presenter.render_cli_error(
                FileNotFoundError(f"Input file not found: {inp_file}"),
                context="clean-scores --input-only",
                examples=[
                    "python3 xflow.py clean-scores",
                    "python3 xflow.py clean-scores --input-only -c config.yaml",
                ],
            )
            return 1

    try:
        with Database(cfg.paths.database_path) as db:
            affected = db.reset_alive_node_scores(target_ids)
    except Exception as err:
        presenter.render_cli_error(err, context="database score reset")
        return 1

    presenter.render_clean_scores_result(
        db_path=cfg.paths.database_path,
        affected=affected,
        detail=detail,
        input_only=input_only,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct CLI argument parser with inherited config flags and concrete examples."""
    common_subparser = argparse.ArgumentParser(add_help=False)
    common_subparser.add_argument(
        "--config",
        "-c",
        default=argparse.SUPPRESS,
        help="Path to global configuration file (default: config.yaml)",
    )

    epilog_text = (
        "Examples:\n"
        "  python3 xflow.py list\n"
        "  python3 xflow.py run audit -c config.yaml\n"
        "  python3 xflow.py run workflows/speed-test.yaml\n"
        "  python3 xflow.py stats\n"
        "  python3 xflow.py clean-scores --input-only\n"
    )

    parser = XrayFlowArgumentParser(
        prog="xrayflow",
        description="XrayFlow: Modular, YAML-driven V2Ray/Xray proxy testing and benchmarking engine",
        epilog=epilog_text,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--config",
        "-c",
        default=None,
        help="Path to global configuration file (default: <project_root>/config.yaml)",
    )

    subparsers = parser.add_subparsers(dest="command", help="Operational mode")

    # run command
    run_parser = subparsers.add_parser(
        "run",
        parents=[common_subparser],
        help="Execute a declarative workflow preset",
        epilog="Example:\n  python3 xflow.py run audit -c config.yaml",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    run_parser.add_argument(
        "workflow",
        help="Name or file path of workflow to execute (e.g. audit, speed-test)",
    )

    # stats command
    subparsers.add_parser(
        "stats",
        parents=[common_subparser],
        help="Show SQLite database statistics and leaderboard",
        epilog="Example:\n  python3 xflow.py stats -c config.yaml",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # list command
    list_parser = subparsers.add_parser(
        "list",
        parents=[common_subparser],
        help="List all available workflow presets",
        epilog="Example:\n  python3 xflow.py list --dir workflows",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    list_parser.add_argument(
        "--dir",
        "-d",
        default=None,
        help="Custom workflows directory to inspect",
    )

    # clean-scores command
    clean_parser = subparsers.add_parser(
        "clean-scores",
        aliases=["reset-scores"],
        parents=[common_subparser],
        help="Reset cumulative scores and tournament ranks to 0 for alive nodes in the database (dead nodes remain dead)",
        epilog="Example:\n  python3 xflow.py clean-scores --input-only",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    clean_parser.add_argument(
        "--input-only",
        "-i",
        action="store_true",
        help="Only reset scores for alive nodes matching the input file (data/input.txt)",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI application entrypoint."""
    configure_console_encoding()
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    if args.command == "run":
        if sys.platform == "win32" and hasattr(asyncio, "WindowsProactorEventLoopPolicy"):
            if not isinstance(asyncio.get_event_loop_policy(), asyncio.WindowsProactorEventLoopPolicy):
                asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        try:
            if loop is not None and loop.is_running():
                import concurrent.futures

                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    return pool.submit(
                        asyncio.run,
                        execute_run_workflow(args.workflow, config_path=args.config),
                    ).result()
            return asyncio.run(execute_run_workflow(args.workflow, config_path=args.config))
        except KeyboardInterrupt:
            RichEventSubscriber(
                console=create_console(stderr=False),
                err_console=create_console(stderr=True),
            ).on_interrupted()
            return 130

    elif args.command == "stats":
        return execute_stats(config_path=args.config)
    elif args.command == "list":
        custom_dir = getattr(args, "dir", None)
        return execute_list(workflows_dir=custom_dir)
    elif args.command in ("clean-scores", "reset-scores"):
        input_only = getattr(args, "input_only", False)
        return execute_clean_scores(config_path=args.config, input_only=input_only)

    return 0


if __name__ == "__main__":
    sys.exit(main())
