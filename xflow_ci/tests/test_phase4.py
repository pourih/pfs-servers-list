"""Comprehensive unit and integration test suite for XrayFlow Phase 4."""
from __future__ import annotations

import io
from pathlib import Path
import sys
from unittest.mock import AsyncMock, MagicMock, patch
import pytest

# Ensure xrayflow root directory is in python search path
XRAYFLOW_ROOT = Path(__file__).resolve().parent.parent
if str(XRAYFLOW_ROOT) not in sys.path:
    sys.path.insert(0, str(XRAYFLOW_ROOT))

from rich.console import Console

from src.cli.main import build_parser, execute_list, execute_stats, main, resolve_workflow_path
from src.cli.presenter import RichEventSubscriber
from src.core.config import AppConfig
from src.data.db import Database
from src.data.models import NodeRecord
from src.events.bus import EventBus
from src.events.models import BatchProgress, NodeTested, RoundProgress, StageFinished, StageStarted
from src.parser.uri_parser import parse_uri
from src.pipeline.base import STAGE_REGISTRY, create_stage
from src.pipeline.context import NodeCandidate, PipelineContext
from src.pipeline.engine import PipelineEngine


WORKFLOW_NAMES = [
    "audit",
    "speed-test",
    "subrank",
    "identify",
    "scratch",
    "stability",
    "greynoise",
]


def test_all_eight_yaml_presets_exist_and_validate():
    """Verify that all built-in workflow presets exist, parse, and instantiate cleanly."""
    workflows_dir = XRAYFLOW_ROOT / "workflows"
    assert workflows_dir.is_dir()

    for wf_name in WORKFLOW_NAMES:
        wf_file = workflows_dir / f"{wf_name}.yaml"
        assert wf_file.is_file(), f"Workflow file {wf_file} is missing"

        wf_def = PipelineEngine.load_workflow(wf_file)
        assert wf_def.name == wf_name
        assert len(wf_def.description) > 0
        assert len(wf_def.pipeline) > 0

        # Verify every stage instantiates without unknown stage or parameter errors
        stages = wf_def.get_stages()
        assert len(stages) > 0
        for stage_cfg in stages:
            assert stage_cfg.stage in STAGE_REGISTRY, f"Stage {stage_cfg.stage} not in STAGE_REGISTRY"
            stage_instance = create_stage(stage_cfg.stage, stage_cfg.params)
            assert stage_instance is not None
            assert stage_instance.stage_name == stage_cfg.stage


def test_resolve_workflow_path():
    """Verify workflow name resolution handles both name stems and direct paths."""
    workflows_dir = XRAYFLOW_ROOT / "workflows"

    # 1. By stem name
    resolved = resolve_workflow_path("audit", workflows_dir=workflows_dir)
    assert resolved.name == "audit.yaml"
    assert resolved.is_file()

    # 2. By direct file path
    direct_path = workflows_dir / "speed-test.yaml"
    resolved_direct = resolve_workflow_path(str(direct_path), workflows_dir=workflows_dir)
    assert resolved_direct == direct_path

    # 3. Nonexistent workflow raises FileNotFoundError
    with pytest.raises(FileNotFoundError):
        resolve_workflow_path("non_existent_preset", workflows_dir=workflows_dir)


def test_rich_event_subscriber_lifecycle():
    """Verify that RichEventSubscriber receives all domain events and renders cleanly."""
    out_buf = io.StringIO()
    console = Console(file=out_buf, force_terminal=False, width=120)
    subscriber = RichEventSubscriber(console=console)

    bus = EventBus()
    subscriber.attach(bus)

    # Header
    subscriber.render_header("test-workflow", "A test pipeline description")
    output = out_buf.getvalue()
    assert "test-workflow" in output
    assert "A test pipeline description" in output

    # Events
    bus.publish(StageStarted(stage_name="batch_ping", total_items=20))
    bus.publish(
        BatchProgress(
            batch_index=1,
            total_batches=2,
            current_node=10,
            total_nodes=20,
            node_id="abcdef123456",
            success=True,
        )
    )
    bus.publish(
        RoundProgress(
            round_num=2,
            completed=3,
            total=8,
            node_id="abcdef123456",
            speed_mbps=14.85,
            passed=True,
        )
    )
    bus.publish(
        NodeTested(
            node_id="abcdef123456",
            success=True,
            latency_ms=45.2,
            speed_mbps=14.85,
        )
    )
    bus.publish(StageFinished(stage_name="batch_ping", passed_items=18, failed_items=2))

    rendered_text = out_buf.getvalue()
    assert "batch_ping" in rendered_text
    assert "Round 2" in rendered_text
    assert "18 passed" in rendered_text


def test_rich_event_subscriber_summaries(tmp_path: Path):
    """Verify final summary and database statistics tables rendering."""
    out_buf = io.StringIO()
    console = Console(file=out_buf, force_terminal=False, width=120)
    subscriber = RichEventSubscriber(console=console)

    cfg = AppConfig.model_validate(
        {
            "general": {"node_prefix": "test_pre"},
            "paths": {
                "bin_dir": str(tmp_path / "bin"),
                "database_path": str(tmp_path / "test.db"),
                "subscriptions_file": str(tmp_path / "subs.txt"),
                "nodes_file": str(tmp_path / "nodes.txt"),
                "blacklist_file": str(tmp_path / "bl.txt"),
                "results_dir": str(tmp_path / "res"),
            },
        }
    )
    db = Database(cfg.paths.database_path)
    bus = EventBus()

    node = parse_uri("vless://uuid-1@198.51.100.1:443?type=tcp&security=none#DE-Node")
    cand = NodeCandidate(
        node=node,
        seq_id=1,
        country_code="DE",
        isp="Hetzner",
        latency_ms=65.0,
        speed_mbps=22.4,
        cumulative_score=4,
    )
    ctx = PipelineContext(
        config=cfg,
        db=db,
        event_bus=bus,
        xray_binary=tmp_path / "bin" / ("xray.exe" if sys.platform == "win32" else "xray"),
        candidates=[cand],
    )

    # 1. Render final summary
    subscriber.render_final_summary(ctx, elapsed_sec=2.5)
    rendered = out_buf.getvalue()
    assert "Hetzner" in rendered
    assert "65 ms" in rendered
    assert "22.4 M" in rendered

    # 2. Render subrank summary
    out_buf.truncate(0)
    out_buf.seek(0)
    ctx_subrank = PipelineContext(
        config=cfg,
        db=db,
        event_bus=bus,
        xray_binary=tmp_path / "bin" / ("xray.exe" if sys.platform == "win32" else "xray"),
        candidates=[],
        source_scores={"https://example.com/sub": 0.885},
    )
    subscriber.render_final_summary(ctx_subrank, elapsed_sec=1.1)
    subrank_out = out_buf.getvalue()
    assert "0.8850" in subrank_out
    assert "https://example.com/sub" in subrank_out

    # 3. Render stats
    out_buf.truncate(0)
    out_buf.seek(0)
    stats_data = {
        "total_nodes": 50,
        "active_nodes": 45,
        "dead_nodes": 5,
        "tested_nodes": 40,
        "total_sources": 3,
    }
    leaderboard = [
        {
            "source_url": "https://example.com/sub",
            "network": "all",
            "total_tested": 30,
            "total_alive": 25,
            "avg_wilson_score": 0.7654,
        }
    ]
    top_node_rec = NodeRecord(
        node_id="nid1",
        raw_uri="vless://u1@198.51.100.1:443?type=tcp&security=none#DE",
        server_address="198.51.100.1",
        port=443,
        seq_id=1,
        geo_country="DE",
        isp="Hetzner",
        http_latency_ms=50.0,
        last_speed_mbps=15.0,
        cumulative_score=10,
        protocol="vless",
    )
    subscriber.render_stats(stats_data, leaderboard, [top_node_rec])
    stats_out = out_buf.getvalue()
    assert "Total Persistent Nodes" in stats_out
    assert "0.7654" in stats_out
    assert "10 pts" in stats_out
    db.close()


def test_cli_list_command():
    """Verify that CLI list command discovers and lists all workflows."""
    exit_code = execute_list(workflows_dir=str(XRAYFLOW_ROOT / "workflows"))
    assert exit_code == 0

    # Also test through main
    ret = main(["list"])
    assert ret == 0


def test_cli_stats_command(tmp_path: Path):
    """Verify that CLI stats command executes cleanly against a database."""
    cfg_file = tmp_path / "config.yaml"
    tmp_posix = tmp_path.as_posix()
    cfg_file.write_text(
        f"""
general:
  node_prefix: "test"
paths:
  bin_dir: "{tmp_posix}/bin"
  database_path: "{tmp_posix}/data/xrayflow.db"
  subscriptions_file: "{tmp_posix}/data/subscriptions.txt"
  nodes_file: "{tmp_posix}/data/nodes.txt"
  blacklist_file: "{tmp_posix}/data/blacklist.txt"
  results_dir: "{tmp_posix}/results"
xray:
  startup_timeout_sec: 5.0
  base_socks_port: 10800
  base_http_port: 11800
""",
        encoding="utf-8",
    )

    exit_code = execute_stats(config_path=str(cfg_file))
    assert exit_code == 0

    ret = main(["stats", "-c", str(cfg_file)])
    assert ret == 0


@pytest.mark.asyncio
async def test_cli_run_workflow_end_to_end(tmp_path: Path):
    """Verify full end-to-end workflow execution from CLI main."""
    # 1. Setup mock environment
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    fake_xray = bin_dir / ("xray.exe" if sys.platform == "win32" else "xray")
    fake_xray.touch(mode=0o755)

    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    nodes_file = data_dir / "nodes.txt"
    nodes_file.write_text(
        "vless://u1@198.51.100.1:443?type=tcp&security=none#Node1\n"
        "vless://u2@198.51.100.2:443?type=tcp&security=none#Node2\n",
        encoding="utf-8",
    )

    results_dir = tmp_path / "results"
    output_target = results_dir / "nodes_out.txt"

    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        f"""
general:
  node_prefix: "xcli"
paths:
  bin_dir: "{bin_dir.as_posix()}"
  database_path: "{data_dir.as_posix()}/test.db"
  subscriptions_file: "{data_dir.as_posix()}/subscriptions.txt"
  nodes_file: "{nodes_file.as_posix()}"
  blacklist_file: "{data_dir.as_posix()}/blacklist.txt"
  results_dir: "{results_dir.as_posix()}"
xray:
  startup_timeout_sec: 2.0
  base_socks_port: 17800
  base_http_port: 18800
""",
        encoding="utf-8",
    )

    # 2. Create custom workflow
    wf_file = tmp_path / "test_flow.yaml"
    wf_file.write_text(
        f"""
name: "test-flow"
description: "End to end integration flow"

pipeline:
  - stage: ingest
    from:
      - "nodes"
    sync_to_db: true

  - stage: filter
    dedup_by: "fingerprint"
    apply_blacklist: false
    require_valid_xray: false

  - stage: remark
    template: "{{prefix}}-{{seq_id:04d}} | {{flag}} {{cc}} | {{score}}pts"

  - stage: export
    target_file: "{output_target.as_posix()}"
    sync_sqlite: true
""",
        encoding="utf-8",
    )

    # 3. Execute via CLI main
    exit_code = main(["run", str(wf_file), "-c", str(cfg_file)])
    assert exit_code == 0

    # 4. Verify output file and contents
    assert output_target.is_file()
    lines = [l.strip() for l in output_target.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(lines) == 2
    assert "xcli-0001" in lines[0]
    assert "xcli-0002" in lines[1]

    # 5. Verify SQLite database persistence
    db = Database(data_dir / "test.db")
    active = db.get_active_nodes()
    assert len(active) == 2
    assert active[0].seq_id == 1
    assert active[1].seq_id == 2
    db.close()
