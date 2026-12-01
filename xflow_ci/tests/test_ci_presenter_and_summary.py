"""Tests for CIEventSubscriber workflow commands, Step Summary Markdown, and run_ci.py execution."""
from __future__ import annotations

import io
import json
from pathlib import Path
import sqlite3
import sys
from unittest.mock import patch
import pytest
from rich.console import Console

XFLOW_CI_ROOT = Path(__file__).resolve().parent.parent
if str(XFLOW_CI_ROOT) not in sys.path:
    sys.path.insert(0, str(XFLOW_CI_ROOT))

import run_ci
from src.cli.presenter import (
    CIEventSubscriber,
    build_github_step_summary_markdown,
    write_github_step_summary,
)
from src.core.config import AppConfig
from src.data.db import Database
from src.events.bus import EventBus
from src.events.models import (
    GeoProgress,
    GreyNoiseProgress,
    PipelineFailed,
    StageDiagnostic,
    StageFinished,
    StageStarted,
)
from src.parser.uri_parser import parse_uri
from src.pipeline.context import NodeCandidate, PipelineContext


def _write_test_config(tmp_path: Path) -> Path:
    cfg_path = tmp_path / "config.yaml"
    (tmp_path / "data").mkdir(parents=True, exist_ok=True)
    (tmp_path / "workflows").mkdir(parents=True, exist_ok=True)
    (tmp_path / "data" / "subscriptions.txt").write_text("", encoding="utf-8")
    (tmp_path / "data" / "blacklist.txt").write_text("", encoding="utf-8")
    cfg_path.write_text(
        "\n".join(
            [
                "general:",
                '  node_prefix: "xFlowOnline"',
                '  log_level: "INFO"',
                "paths:",
                '  bin_dir: "bin"',
                '  database_path: "data/xrayflow.db"',
                '  subscriptions_file: "data/subscriptions.txt"',
                '  nodes_file: "data/subscriptions.txt"',
                '  input_file: "data/subscriptions.txt"',
                '  output_file: "results/candidate_xflow.txt"',
                '  blacklist_file: "data/blacklist.txt"',
                '  results_dir: "results"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return cfg_path


def test_ci_presenter_groups_annotations_and_secret_redaction():
    """Verify balanced ::group::/::endgroup:: lines, annotations, redaction, and zero emojis."""
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    con = Console(file=out_buf, force_terminal=False, no_color=True, width=110)
    err_con = Console(file=err_buf, force_terminal=False, no_color=True, width=110)

    presenter = CIEventSubscriber(console=con, err_console=err_con, github_commands=True)
    bus = EventBus()
    presenter.attach(bus)

    bus.publish(StageStarted(stage_name="geo_lookup", stage_index=1, total_stages=2, total_items=2))
    bus.publish(
        GeoProgress(
            completed=1,
            total=2,
            node_id="node11112222",
            country_code="DE",
            isp="Hetzner",
            rate_limited=True,
            error="token=secret_geo_tok_999 failed",
        )
    )
    bus.publish(
        StageDiagnostic(
            stage_name="geo_lookup",
            severity="warning",
            title="HTTP 429 Rate Limit",
            detail="URL https://sub.example.com?token=abc1234567890 hit HTTP 429",
        )
    )
    bus.publish(StageFinished(stage_name="geo_lookup", passed_items=1, failed_items=0, cached_items=0, elapsed_sec=1.25))

    bus.publish(StageStarted(stage_name="speed_tournament", stage_index=2, total_stages=2, total_items=1))
    bus.publish(
        PipelineFailed(
            stage_name="speed_tournament",
            stage_index=2,
            total_stages=2,
            error_type="RuntimeError",
            error_message="boom token=topsecretvalue123",
            elapsed_sec=0.5,
        )
    )
    presenter.close()

    stdout_txt = out_buf.getvalue()
    stderr_txt = err_buf.getvalue()
    lines = stdout_txt.splitlines()

    group_lines = [l for l in lines if l.startswith("::group::")]
    end_lines = [l for l in lines if l == "::endgroup::"]
    assert len(group_lines) == 2
    assert len(end_lines) == 2
    assert lines.index(group_lines[0]) < lines.index("::endgroup::") < lines.index(group_lines[1])

    assert "::warning::" in stdout_txt
    assert "::error::" in stdout_txt
    assert "secret_geo_tok_999" not in stdout_txt
    assert "abc1234567890" not in stdout_txt
    assert "topsecretvalue123" not in stdout_txt
    assert "topsecretvalue123" not in stderr_txt
    assert "🇩🇪" not in stdout_txt


def test_step_summary_markdown_formats_survivors_and_subrank(tmp_path: Path):
    """Verify build_github_step_summary_markdown emits clean redacted Markdown tables."""
    cfg = AppConfig()
    cfg.paths.database_path = tmp_path / "db.sqlite"
    db = Database(cfg.paths.database_path)
    bus = EventBus()
    try:
        node = parse_uri("vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?type=tcp#xFlowOnline-0001")
        assert node is not None
        cand = NodeCandidate(
            node=node,
            seq_id=1,
            country_code="NL",
            isp="Contabo",
            latency_ms=85.0,
            speed_mbps=12.5,
            cumulative_score=3,
        )
        ctx = PipelineContext(
            config=cfg,
            db=db,
            event_bus=bus,
            xray_binary=Path("xray"),
            workflow_name="scratch",
            candidates=[cand],
        )
        presenter = CIEventSubscriber(console=Console(file=io.StringIO(), no_color=True))
        presenter.stage_history = [
            {"stage": "ingest", "passed": 10, "failed": 0, "cached": 0, "elapsed_sec": 0.4, "throughput": 25.0}
        ]
        presenter.warnings = ["HTTP 429 on https://example.org/sub?token=secret999"]
        meta = {
            "workflow": "scratch",
            "status": "success",
            "elapsed_sec": 4.2,
            "surviving_count": 1,
            "min_nodes": 1,
            "publish_output": True,
            "output_file": "results/candidate_xflow.txt",
            "csv_file": None,
            "geo_rate_limited": 1,
            "greynoise_rate_limited": 0,
        }
        summary_file = tmp_path / "step_summary.md"
        write_github_step_summary(summary_file, ctx, meta, presenter)
        md = summary_file.read_text(encoding="utf-8")

        assert "## xFlowOnline CI Run: `scratch`" in md
        assert "### Stage Funnel & Timing" in md
        assert "### API Resilience & Alerts" in md
        assert "Geo/Google HTTP 429 rate-limited nodes retained: `1`" in md
        assert "secret999" not in md
        assert "### Top Surviving Nodes (1 of 1)" in md
        assert "11111111-1111-1111-1111-111111111111" not in md

        # Subrank variant
        sub_ctx = PipelineContext(
            config=cfg,
            db=db,
            event_bus=bus,
            xray_binary=Path("xray"),
            workflow_name="subrank",
            source_scores={"https://feed.example.org/list?key=mysecretkey123": 0.7854},
        )
        sub_meta = {**meta, "workflow": "subrank", "surviving_count": 0, "publish_output": False, "csv_file": "results/ranked_subscriptions.csv"}
        sub_md = build_github_step_summary_markdown(sub_ctx, sub_meta, presenter)
        assert "### Subscription Leaderboard" in sub_md
        assert "0.7854" in sub_md
        assert "mysecretkey123" not in sub_md
    finally:
        db.close()


@pytest.mark.asyncio
async def test_run_ci_publish_success_and_remark_prefix(tmp_path: Path):
    """End-to-end mocked run_ci verifies xFlowOnline remarks, run_meta.json, WAL checkpoint, and summary."""
    cfg_path = _write_test_config(tmp_path)
    wf_path = tmp_path / "workflows" / "custom.yaml"
    wf_path.write_text(
        "\n".join(
            [
                'name: "custom"',
                'description: "Mock CI run"',
                "pipeline:",
                "  - stage: ingest",
                '    from: ["subscriptions"]',
                "    sync_to_db: true",
                "  - stage: remark",
                '    template: "{prefix}-{seq_id:04d} | {cc} | {score}pts"',
                "  - stage: export",
                '    target_file: "output"',
                "    sync_sqlite: true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    fake_xray = tmp_path / "bin" / "xray"
    fake_xray.parent.mkdir(parents=True, exist_ok=True)
    fake_xray.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_xray.chmod(0o755)

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    summary_path = tmp_path / "summary.md"
    meta_path = tmp_path / "results" / "run_meta.json"

    async def fake_ingest_execute(self, ctx: PipelineContext) -> PipelineContext:
        parsed = parse_uri("vless://22222222-2222-2222-2222-222222222222@198.51.100.25:443?type=tcp&security=none#orig")
        assert parsed is not None
        cand = NodeCandidate(node=parsed, country_code="US", isp="Cloudflare", latency_ms=42.0, cumulative_score=2)
        cand.seq_id = ctx.db.upsert_node(cand.to_node_record())
        ctx.candidates.append(cand)
        return ctx

    with patch("src.core.binary_manager.BinaryManager.ensure_binary", return_value=fake_xray), patch(
        "src.pipeline.stages.ingest.IngestStage.execute", new=fake_ingest_execute
    ):
        rc, meta = await run_ci.execute_ci_run(
            workflow_name=str(wf_path),
            min_nodes=1,
            config_path=cfg_path,
            summary_path=summary_path,
            meta_out=meta_path,
            console=Console(file=out_buf, no_color=True, width=110),
            err_console=Console(file=err_buf, no_color=True, width=110),
        )

    assert rc == 0
    assert meta["status"] == "success"
    assert meta["publish_output"] is True
    assert meta["surviving_count"] == 1
    assert meta_path.is_file()

    staged_file = tmp_path / "results" / "candidate_xflow.txt"
    assert staged_file.is_file()
    exported_uri = staged_file.read_text(encoding="utf-8").strip()
    assert "xFlowOnline-0001" in exported_uri
    assert "2pts" in exported_uri

    # Database must be cleanly checkpointed (no lingering populated WAL)
    wal_file = tmp_path / "data" / "xrayflow.db-wal"
    assert (not wal_file.exists()) or wal_file.stat().st_size == 0
    with sqlite3.connect(tmp_path / "data" / "xrayflow.db") as conn:
        assert conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] == 1

    assert summary_path.is_file()
    assert "xFlowOnline CI Run" in summary_path.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_run_ci_empty_threshold_preserves_output_and_emits_warning(tmp_path: Path):
    """When surviving_count < min_nodes, publishing is blocked with ::warning:: and exit 0 for cache."""
    cfg_path = _write_test_config(tmp_path)
    wf_path = tmp_path / "workflows" / "empty_test.yaml"
    wf_path.write_text(
        "\n".join(
            [
                'name: "empty_test"',
                'description: "Empty threshold test"',
                "pipeline:",
                "  - stage: ingest",
                '    from: ["subscriptions"]',
                "  - stage: export",
                '    target_file: "output"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    fake_xray = tmp_path / "bin" / "xray"
    fake_xray.parent.mkdir(parents=True, exist_ok=True)
    fake_xray.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_xray.chmod(0o755)

    out_buf = io.StringIO()
    summary_path = tmp_path / "summary.md"
    meta_path = tmp_path / "results" / "run_meta.json"

    async def fake_empty_ingest(self, ctx: PipelineContext) -> PipelineContext:
        return ctx

    with patch("src.core.binary_manager.BinaryManager.ensure_binary", return_value=fake_xray), patch(
        "src.pipeline.stages.ingest.IngestStage.execute", new=fake_empty_ingest
    ):
        rc, meta = await run_ci.execute_ci_run(
            workflow_name=str(wf_path),
            min_nodes=3,
            config_path=cfg_path,
            summary_path=summary_path,
            meta_out=meta_path,
            console=Console(file=out_buf, no_color=True, width=110),
            err_console=Console(file=io.StringIO(), no_color=True, width=110),
        )

    assert rc == 0
    assert meta["status"] == "empty"
    assert meta["publish_output"] is False
    assert meta["surviving_count"] == 0
    assert "::warning::" in out_buf.getvalue()


@pytest.mark.asyncio
async def test_run_ci_subrank_non_publishing_without_empty_warning(tmp_path: Path):
    """Subrank sets publish_output=false and uploads CSV without emitting a false empty-run warning."""
    cfg_path = _write_test_config(tmp_path)
    wf_path = tmp_path / "workflows" / "subrank.yaml"
    wf_path.write_text(
        "\n".join(
            [
                'name: "subrank"',
                'description: "Subrank benchmark"',
                "pipeline:",
                "  - stage: ingest",
                '    from: ["subscriptions"]',
                "    sync_to_db: false",
                "  - stage: export",
                "    target_file: null",
                "    sync_sqlite: false",
                '    export_subrank_csv: "results/ranked_subscriptions.csv"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    fake_xray = tmp_path / "bin" / "xray"
    fake_xray.parent.mkdir(parents=True, exist_ok=True)
    fake_xray.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_xray.chmod(0o755)

    out_buf = io.StringIO()
    summary_path = tmp_path / "summary.md"
    meta_path = tmp_path / "results" / "run_meta.json"

    async def fake_subrank_ingest(self, ctx: PipelineContext) -> PipelineContext:
        ctx.db.record_subrank_probe("https://sub.example.org/nodes.txt", "all", 10, 8, 0.56)
        ctx.source_scores["https://sub.example.org/nodes.txt"] = 0.56
        return ctx

    with patch("src.core.binary_manager.BinaryManager.ensure_binary", return_value=fake_xray), patch(
        "src.pipeline.stages.ingest.IngestStage.execute", new=fake_subrank_ingest
    ):
        rc, meta = await run_ci.execute_ci_run(
            workflow_name=str(wf_path),
            min_nodes=5,
            config_path=cfg_path,
            summary_path=summary_path,
            meta_out=meta_path,
            console=Console(file=out_buf, no_color=True, width=110),
            err_console=Console(file=io.StringIO(), no_color=True, width=110),
        )

    assert rc == 0
    assert meta["status"] == "success"
    assert meta["is_publishing_workflow"] is False
    assert meta["publish_output"] is False
    assert meta["csv_file"] is not None and Path(meta["csv_file"]).is_file()
    assert "skipping xflow.txt update" not in out_buf.getvalue()
    assert "https://sub.example.org/nodes.txt" in summary_path.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_run_ci_wal_checkpoint_runs_even_on_stage_failure(tmp_path: Path):
    """On unhandled PipelineFailed abort, SQLite WAL still checkpoints and closes cleanly."""
    cfg_path = _write_test_config(tmp_path)
    wf_path = tmp_path / "workflows" / "boom.yaml"
    wf_path.write_text(
        "\n".join(
            [
                'name: "boom"',
                'description: "Failure checkpoint test"',
                "pipeline:",
                "  - stage: ingest",
                '    from: ["subscriptions"]',
                "  - stage: filter",
                '    dedup_by: "addr_port"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    fake_xray = tmp_path / "bin" / "xray"
    fake_xray.parent.mkdir(parents=True, exist_ok=True)
    fake_xray.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_xray.chmod(0o755)

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    summary_path = tmp_path / "summary.md"
    meta_path = tmp_path / "results" / "run_meta.json"
    checkpoints: list[str] = []

    orig_checkpoint = run_ci._checkpoint_and_close_db

    def tracked_checkpoint(db):
        checkpoints.append("called")
        orig_checkpoint(db)

    async def fake_ok_ingest(self, ctx: PipelineContext) -> PipelineContext:
        parsed = parse_uri("vless://33333333-3333-3333-3333-333333333333@198.51.100.30:443?type=tcp#n")
        assert parsed is not None
        cand = NodeCandidate(node=parsed)
        ctx.db.upsert_node(cand.to_node_record())
        ctx.candidates.append(cand)
        return ctx

    async def exploding_filter(self, ctx: PipelineContext) -> PipelineContext:
        raise RuntimeError("synthetic stage crash")

    with patch("src.core.binary_manager.BinaryManager.ensure_binary", return_value=fake_xray), patch(
        "src.pipeline.stages.ingest.IngestStage.execute", new=fake_ok_ingest
    ), patch("src.pipeline.stages.filter.FilterStage.execute", new=exploding_filter), patch(
        "run_ci._checkpoint_and_close_db", side_effect=tracked_checkpoint
    ):
        rc, meta = await run_ci.execute_ci_run(
            workflow_name=str(wf_path),
            min_nodes=1,
            config_path=cfg_path,
            summary_path=summary_path,
            meta_out=meta_path,
            console=Console(file=out_buf, no_color=True, width=110),
            err_console=Console(file=err_buf, no_color=True, width=110),
        )

    assert rc == 1
    assert meta["status"] == "failed"
    assert meta["publish_output"] is False
    assert checkpoints == ["called"]
    assert "::error::" in out_buf.getvalue()
    assert json.loads(meta_path.read_text(encoding="utf-8"))["status"] == "failed"


@pytest.mark.asyncio
async def test_run_ci_blacklist_delta_tracking_preserves_manual_edits(tmp_path: Path):
    """Empty run still exports newly auto-blacklisted lines to blacklist_additions.txt without old entries."""
    cfg_path = _write_test_config(tmp_path)
    (tmp_path / "data" / "blacklist.txt").write_text("1.2.3.4  # Manual rule\n", encoding="utf-8")
    wf_path = tmp_path / "workflows" / "bl_delta.yaml"
    wf_path.write_text(
        "\n".join(
            [
                'name: "bl_delta"',
                'description: "Blacklist delta test"',
                "pipeline:",
                "  - stage: ingest",
                '    from: ["subscriptions"]',
                "  - stage: export",
                '    target_file: "output"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    fake_xray = tmp_path / "bin" / "xray"
    fake_xray.parent.mkdir(parents=True, exist_ok=True)
    fake_xray.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_xray.chmod(0o755)

    summary_path = tmp_path / "summary.md"
    meta_path = tmp_path / "results" / "run_meta.json"

    async def fake_ingest_with_blacklist(self, ctx: PipelineContext) -> PipelineContext:
        from src.parser.fingerprint import append_to_blacklist

        parsed = parse_uri("vless://77777777-7777-7777-7777-777777777777@203.0.113.88:443?type=tcp#bad")
        assert parsed is not None
        append_to_blacklist(ctx.config.paths.blacklist_file, parsed, reason="Banned Region: IR", db=ctx.db)
        return ctx

    with patch("src.core.binary_manager.BinaryManager.ensure_binary", return_value=fake_xray), patch(
        "src.pipeline.stages.ingest.IngestStage.execute", new=fake_ingest_with_blacklist
    ):
        rc, meta = await run_ci.execute_ci_run(
            workflow_name=str(wf_path),
            min_nodes=1,
            config_path=cfg_path,
            summary_path=summary_path,
            meta_out=meta_path,
            console=Console(file=io.StringIO(), no_color=True, width=110),
            err_console=Console(file=io.StringIO(), no_color=True, width=110),
        )

    assert rc == 0
    assert meta["status"] == "empty"
    assert meta["publish_output"] is False
    assert meta["blacklist_additions_count"] == 2  # IP + node_id appended by append_to_blacklist
    additions_file = tmp_path / "results" / "blacklist_additions.txt"
    assert additions_file.is_file()
    additions_txt = additions_file.read_text(encoding="utf-8")
    assert "1.2.3.4" not in additions_txt
    assert "203.0.113.88  # Banned Region: IR" in additions_txt
