"""Comprehensive unit and integration test suite for XrayFlow Phase 3 stages."""
from __future__ import annotations

import asyncio
from pathlib import Path
import sys
from unittest.mock import AsyncMock, MagicMock, patch
import pytest

# Ensure xrayflow root directory is in python search path
XRAYFLOW_ROOT = Path(__file__).resolve().parent.parent
if str(XRAYFLOW_ROOT) not in sys.path:
    sys.path.insert(0, str(XRAYFLOW_ROOT))

from src.core.config import AppConfig
from src.data.db import Database
from src.events.bus import EventBus
from src.parser.uri_parser import ParsedNode, parse_uri
from src.pipeline.base import STAGE_REGISTRY, Stage, create_stage
from src.pipeline.context import NodeCandidate, PipelineContext
from src.pipeline.engine import PipelineEngine, StageConfig, WorkflowDefinition
from src.pipeline.stages.diagnostic import PhysicsDiagnosticStage, calculate_effective_speed
from src.pipeline.stages.export import ExportStage
from src.pipeline.stages.filter import FilterStage
from src.pipeline.stages.geo import GeoLookupStage
from src.pipeline.stages.ingest import IngestStage
from src.pipeline.stages.probe import BatchPingStage
from src.pipeline.stages.remark import RemarkStage
from src.pipeline.stages.source_scorer import SourceScorerStage, wilson_lower_bound
from src.pipeline.stages.speed import SpeedTournamentStage


@pytest.fixture
def test_context(tmp_path: Path) -> PipelineContext:
    """Create a fully initialized PipelineContext backed by a temporary SQLite database."""
    config_dict = {
        "general": {"node_prefix": "xflow_test", "log_level": "DEBUG"},
        "paths": {
            "bin_dir": str(tmp_path / "bin"),
            "database_path": str(tmp_path / "test.db"),
            "subscriptions_file": str(tmp_path / "subscriptions.txt"),
            "nodes_file": str(tmp_path / "nodes.txt"),
            "blacklist_file": str(tmp_path / "blacklist.txt"),
            "results_dir": str(tmp_path / "results"),
        },
        "xray": {
            "startup_timeout_sec": 2.0,
            "base_socks_port": 15800,
            "base_http_port": 16800,
        },
    }
    cfg = AppConfig.model_validate(config_dict)
    cfg.ensure_dirs()
    db = Database(cfg.paths.database_path)
    bus = EventBus()
    fake_xray = tmp_path / "bin" / ("xray.exe" if sys.platform == "win32" else "xray")
    fake_xray.touch(mode=0o755)

    ctx = PipelineContext(
        config=cfg,
        db=db,
        event_bus=bus,
        xray_binary=fake_xray,
        workflow_name="test_suite",
    )
    yield ctx
    db.close()


def test_stage_registry_contains_all_nine_stages():
    """Verify that all 9 pipeline stages are correctly imported and registered."""
    expected_stages = {
        "ingest": IngestStage,
        "filter": FilterStage,
        "source_scorer": SourceScorerStage,
        "batch_ping": BatchPingStage,
        "geo_lookup": GeoLookupStage,
        "speed_tournament": SpeedTournamentStage,
        "physics_diagnostic": PhysicsDiagnosticStage,
        "remark": RemarkStage,
        "export": ExportStage,
    }

    for name, expected_cls in expected_stages.items():
        assert name in STAGE_REGISTRY, f"Stage '{name}' is missing from STAGE_REGISTRY"
        assert STAGE_REGISTRY[name] is expected_cls
        instance = create_stage(name)
        assert isinstance(instance, expected_cls)


@pytest.mark.asyncio
async def test_filter_stage_dedup_and_rules(test_context: PipelineContext):
    """Test FilterStage deduplication modes, protocol exclusion, dead drops, and blacklist."""
    ctx = test_context

    # Populate blacklist file
    ctx.config.paths.blacklist_file.write_text("198.51.100.99\n", encoding="utf-8")

    # Construct test candidates
    node1 = parse_uri("vless://uuid-1@198.51.100.1:443?type=tcp&security=none#Node1")
    node2_dup = parse_uri("vless://uuid-1@198.51.100.1:443?type=tcp&security=none#Node2-Dup")
    node3_diff_port = parse_uri("vless://uuid-1@198.51.100.1:8443?type=tcp&security=none#Node3")
    node4_ss = parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@198.51.100.2:8388#Node4-SS")
    node5_blacklisted = parse_uri("vless://uuid-5@198.51.100.99:443?type=tcp&security=none#Node5-Blocked")
    node6_invalid = ParsedNode(raw_uri="invalid://0.0.0.0:0", protocol="invalid_proto", address="0.0.0.0", port=0)

    cand1 = NodeCandidate(node=node1)
    cand2_dup = NodeCandidate(node=node2_dup)
    cand3_diff_port = NodeCandidate(node=node3_diff_port)
    cand4_ss = NodeCandidate(node=node4_ss)
    cand5_blacklisted = NodeCandidate(node=node5_blacklisted)
    cand6_invalid = NodeCandidate(node=node6_invalid)
    cand7_dead = NodeCandidate(node=node1, is_dead=True)

    ctx.candidates = [cand1, cand2_dup, cand3_diff_port, cand4_ss, cand5_blacklisted, cand6_invalid, cand7_dead]

    # Test 1: Deduplicate by fingerprint, exclude ss, drop dead, apply blacklist, require valid xray
    stage = FilterStage(
        dedup_by="fingerprint",
        apply_blacklist=True,
        drop_dead=True,
        require_valid_xray=True,
        exclude_protocols=["ss"],
    )
    result_ctx = await stage.execute(ctx)

    # Expected survivors: cand1 and cand3_diff_port
    assert len(result_ctx.candidates) == 2
    retained_ids = [c.node_id for c in result_ctx.candidates]
    assert cand1.node_id in retained_ids
    assert cand3_diff_port.node_id in retained_ids

    # Test 2: Deduplicate by addr_port
    ctx.candidates = [
        NodeCandidate(node=parse_uri("vless://u1@198.51.100.1:443?type=tcp&security=none#A")),
        NodeCandidate(node=parse_uri("vless://u2@198.51.100.1:443?type=tcp&security=none#B")),
        NodeCandidate(node=parse_uri("vless://u3@198.51.100.2:443?type=tcp&security=none#C")),
    ]
    stage_addr = FilterStage(dedup_by="addr_port", apply_blacklist=False, require_valid_xray=False)
    res_addr = await stage_addr.execute(ctx)
    assert len(res_addr.candidates) == 2

    # Test 3: Deduplicate by exit_ip, keeping lowest latency
    cand_ip1_fast = NodeCandidate(node=node1, exit_ip="203.0.113.5", latency_ms=120.0)
    cand_ip1_slow = NodeCandidate(node=node3_diff_port, exit_ip="203.0.113.5", latency_ms=450.0)
    cand_ip2 = NodeCandidate(node=node1, exit_ip="203.0.113.6", latency_ms=200.0)
    ctx.candidates = [cand_ip1_slow, cand_ip1_fast, cand_ip2]

    stage_ip = FilterStage(dedup_by="exit_ip", apply_blacklist=False, require_valid_xray=False)
    res_ip = await stage_ip.execute(ctx)
    assert len(res_ip.candidates) == 2
    by_ip = {c.exit_ip: c.latency_ms for c in res_ip.candidates}
    assert by_ip["203.0.113.5"] == 120.0
    assert by_ip["203.0.113.6"] == 200.0


def test_wilson_lower_bound_calculations():
    """Verify Wilson score lower bound mathematical properties."""
    assert wilson_lower_bound(0, 0) == 0.0
    assert wilson_lower_bound(0, 10) >= 0.0
    assert wilson_lower_bound(0, 10) < 0.1

    score_10_of_10 = wilson_lower_bound(10, 10)
    assert 0.65 < score_10_of_10 < 1.0

    score_100_of_100 = wilson_lower_bound(100, 100)
    assert 0.95 < score_100_of_100 < 1.0

    score_50_of_100 = wilson_lower_bound(50, 100)
    assert 0.40 < score_50_of_100 < 0.50

    # Monotonicity with respect to sample size for 100% success rate
    assert score_100_of_100 > score_10_of_10


@pytest.mark.asyncio
async def test_source_scorer_stage(test_context: PipelineContext):
    """Test SourceScorerStage sampling, scoring, and round-robin reordering."""
    ctx = test_context

    node_src1_a = NodeCandidate(node=parse_uri("vless://u1@1.1.1.1:443?type=tcp&security=none#S1A"), source_url="https://sub1.com")
    node_src1_b = NodeCandidate(node=parse_uri("vless://u2@1.1.1.2:443?type=tcp&security=none#S1B"), source_url="https://sub1.com")
    node_src2_a = NodeCandidate(node=parse_uri("vless://u3@2.2.2.1:443?type=tcp&security=none#S2A"), source_url="https://sub2.com")
    node_src2_b = NodeCandidate(node=parse_uri("vless://u4@2.2.2.2:443?type=tcp&security=none#S2B"), source_url="https://sub2.com")
    node_local = NodeCandidate(node=parse_uri("vless://u5@3.3.3.1:443?type=tcp&security=none#Local"), source_url="local")

    ctx.candidates = [node_src1_a, node_src1_b, node_src2_a, node_src2_b, node_local]

    stage = SourceScorerStage(sample_size=10, reorder_candidates=True)

    # Mock _probe_sample so sub1 has 2/2 alive and sub2 has 0/2 alive
    async def mock_probe_sample(c_ctx, sample):
        src = sample[0].source_url
        if "sub1" in src:
            return len(sample), {c.node_id for c in sample}
        return 0, set()

    with patch.object(stage, "_probe_sample", side_effect=mock_probe_sample):
        res = await stage.execute(ctx)

    assert "local" in res.source_scores
    assert res.source_scores["local"] == 1.0
    assert res.source_scores["https://sub1.com"] > res.source_scores["https://sub2.com"]

    # Verify round-robin placement: local first, then sub1, then sub2
    sources_in_order = [c.source_url for c in res.candidates]
    assert sources_in_order[0] == "local"
    assert sources_in_order[1] == "https://sub1.com"


@pytest.mark.asyncio
async def test_batch_ping_stage_execution(test_context: PipelineContext, tmp_path: Path):
    """Test BatchPingStage concurrency, latency recording, streaming file, and early stopping."""
    ctx = test_context
    stream_file = tmp_path / "live_ping.txt"

    cand1 = NodeCandidate(node=parse_uri("vless://u1@1.1.1.1:443?type=tcp&security=none#N1"))
    cand2 = NodeCandidate(node=parse_uri("vless://u2@2.2.2.2:443?type=tcp&security=none#N2"))
    cand3 = NodeCandidate(node=parse_uri("vless://u3@3.3.3.3:443?type=tcp&security=none#N3"))
    cand4 = NodeCandidate(node=parse_uri("vless://u4@4.4.4.4:443?type=tcp&security=none#N4"))

    # Upsert to database so update_test_metrics can locate them
    for c in [cand1, cand2, cand3, cand4]:
        ctx.db.upsert_node(c.to_node_record())

    ctx.candidates = [cand1, cand2, cand3, cand4]

    stage = BatchPingStage(
        batch_size=2,
        concurrency=2,
        stream_output_file=str(stream_file),
        target_working_nodes=2,  # Stop after 2 working nodes
    )

    # Mock ping responses based on candidate remark
    async def mock_ping(sem, port, cand=None):
        remark = cand.node.remark if cand else ""
        if remark == "N1":
            return True, 150.0, None
        elif remark == "N2":
            return False, None, "Connection timeout"
        elif remark == "N3":
            return True, 80.0, None
        return True, 50.0, None

    with patch.object(stage, "_ping_node", side_effect=mock_ping):
        # Mock XrayBatchRunner context manager
        mock_runner = MagicMock()
        mock_runner.__aenter__ = AsyncMock()
        mock_runner.__aexit__ = AsyncMock()
        with patch("src.pipeline.stages.probe.XrayBatchRunner", return_value=mock_runner):
            res = await stage.execute(ctx)

    # Target working nodes was 2, so cand1 and cand3 passed, and stopped before needing more
    assert len(res.candidates) == 2
    # Verify sorted by latency ascending: 80.0 ms before 150.0 ms
    assert res.candidates[0].latency_ms == 80.0
    assert res.candidates[1].latency_ms == 150.0

    # Verify stream file was written
    assert stream_file.is_file()
    lines = [line.strip() for line in stream_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 2


@pytest.mark.asyncio
async def test_geo_lookup_stage(test_context: PipelineContext):
    """Test GeoLookupStage resolving exit IP, country, and dropping blocked countries/Google."""
    ctx = test_context

    cand_de = NodeCandidate(node=parse_uri("vless://u1@1.1.1.1:443?type=tcp&security=none#DE"))
    cand_ir_blocked = NodeCandidate(node=parse_uri("vless://u2@2.2.2.2:443?type=tcp&security=none#IR"))
    cand_google_bad = NodeCandidate(node=parse_uri("vless://u3@3.3.3.3:443?type=tcp&security=none#BadGoogle"))

    for c in [cand_de, cand_ir_blocked, cand_google_bad]:
        ctx.db.upsert_node(c.to_node_record())

    ctx.candidates = [cand_de, cand_ir_blocked, cand_google_bad]

    stage = GeoLookupStage(
        batch_size=10,
        blocked_countries=["IR", "RU", "CN"],
        filter_bad_google=True,
    )

    async def mock_resolve(proxy_url, timeout_sec, check_google, blocked_countries):
        if "15800" in proxy_url:
            return {
                "exit_ip": "185.12.34.56",
                "country_code": "DE",
                "isp": "Hetzner",
                "google_country": "DE",
                "is_google_bad": False,
                "is_blocked": False,
            }
        elif "15801" in proxy_url:
            return {
                "exit_ip": "5.6.7.8",
                "country_code": "IR",
                "isp": "MCI",
                "google_country": "IR",
                "is_google_bad": False,
                "is_blocked": True,
            }
        else:
            return {
                "exit_ip": "194.5.6.7",
                "country_code": "NL",
                "isp": "DigitalOcean",
                "google_country": "NL",
                "is_google_bad": True,
                "is_blocked": False,
            }

    mock_runner = MagicMock()
    mock_runner.__aenter__ = AsyncMock()
    mock_runner.__aexit__ = AsyncMock()

    with patch("src.pipeline.stages.geo.XrayBatchRunner", return_value=mock_runner):
        with patch("src.geo.ip_lookup.GeoLookupService.resolve_node_geo", side_effect=mock_resolve):
            res = await stage.execute(ctx)

    # Only Germany node should survive
    assert len(res.candidates) == 1
    survivor = res.candidates[0]
    assert survivor.country_code == "DE"
    assert survivor.exit_ip == "185.12.34.56"
    assert survivor.isp == "Hetzner"


@pytest.mark.asyncio
async def test_speed_tournament_stage(test_context: PipelineContext):
    """Test SpeedTournamentStage rounds, bottom third elimination, 3-strike handling, and ranks."""
    ctx = test_context

    # 4 Candidates
    cand_fast = NodeCandidate(node=parse_uri("vless://u1@1.1.1.1:443?type=tcp&security=none#Fast"))
    cand_mid = NodeCandidate(node=parse_uri("vless://u2@2.2.2.2:443?type=tcp&security=none#Mid"))
    cand_slow = NodeCandidate(node=parse_uri("vless://u3@3.3.3.3:443?type=tcp&security=none#Slow"))
    cand_fail = NodeCandidate(node=parse_uri("vless://u4@4.4.4.4:443?type=tcp&security=none#Fail"))

    for c in [cand_fast, cand_mid, cand_slow, cand_fail]:
        ctx.db.upsert_node(c.to_node_record())

    ctx.candidates = [cand_fast, cand_mid, cand_slow, cand_fail]

    stage = SpeedTournamentStage(
        batch_size=10,
        elimination_divisor=2,  # Eliminate bottom half each round
        speed_threshold_mbps=0.1,
    )

    # Mock round speeds:
    # Round 1: fast=20.0, mid=10.0, slow=2.0, fail=0.02 (<0.1)
    # Round 2: fast=25.0, mid=8.0
    speeds_r1 = {cand_fast.node_id: 20.0, cand_mid.node_id: 10.0, cand_slow.node_id: 2.0, cand_fail.node_id: 0.02}
    speeds_r2 = {cand_fast.node_id: 25.0, cand_mid.node_id: 8.0}
    current_round = 1

    async def mock_speed(sem, port):
        # Infer node based on port offset
        idx = port - 15800
        if current_round == 1:
            return list(speeds_r1.values())[idx]
        else:
            return list(speeds_r2.values())[idx]

    mock_runner = MagicMock()
    mock_runner.__aenter__ = AsyncMock()
    mock_runner.__aexit__ = AsyncMock()

    with patch("src.pipeline.stages.speed.XrayBatchRunner", return_value=mock_runner):
        with patch.object(stage, "_test_node_speed", side_effect=mock_speed):
            # Patch _run_round to increment current_round
            orig_run_round = stage._run_round
            async def patched_run_round(p_ctx, r_num, pool):
                nonlocal current_round
                current_round = r_num
                await orig_run_round(p_ctx, r_num, pool)

            with patch.object(stage, "_run_round", side_effect=patched_run_round):
                res = await stage.execute(ctx)

    # Cand_fast is the winner:
    # Round 1 (+1), Round 2 (+1), Winner bonus (+1) = 3 pts
    assert cand_fast.cumulative_score >= 3
    assert cand_fast.tournament_rank == 1

    # Verify cand_fail received 1 strike
    fail_rec = ctx.db.get_node(cand_fail.node_id)
    assert fail_rec is not None
    assert fail_rec.consecutive_zero_runs == 1

    # Verify candidates are sorted by score DESC, rank ASC
    assert res.candidates[0].node_id == cand_fast.node_id


def test_physics_diagnostic_effective_speed_formula():
    """Verify physics-based effective throughput formula: E = R * D / (L + D/S)."""
    # Baseline: 100% reliability, 100ms latency, 16 Mbps (2 MB/s), 2 MB payload
    # T = 0.1s + 2.0 / 2.0 = 1.1s.
    # E_MBps = 1.0 * (2.0 / 1.1) = 1.818 MB/s -> 14.545 Mbps
    eff = calculate_effective_speed(reliability=1.0, mean_latency_ms=100.0, mean_speed_mbps=16.0, payload_mb=2.0)
    assert 14.5 < eff < 14.6

    # Zero reliability results in 0.0 effective throughput
    assert calculate_effective_speed(reliability=0.0, mean_latency_ms=100.0, mean_speed_mbps=16.0) == 0.0

    # 50% reliability halves effective throughput
    eff_half = calculate_effective_speed(reliability=0.5, mean_latency_ms=100.0, mean_speed_mbps=16.0, payload_mb=2.0)
    assert abs(eff_half - (eff / 2.0)) < 0.05

    # High latency penalty
    eff_high_lat = calculate_effective_speed(reliability=1.0, mean_latency_ms=2000.0, mean_speed_mbps=16.0, payload_mb=2.0)
    assert eff_high_lat < eff


@pytest.mark.asyncio
async def test_remark_stage_formatting(test_context: PipelineContext):
    """Test RemarkStage templating and URI re-serialization."""
    ctx = test_context

    node = parse_uri("vless://u1@198.51.100.1:443?type=tcp&security=none#OldRemark")
    cand = NodeCandidate(
        node=node,
        seq_id=42,
        country_code="DE",
        isp="Hetzner Online",
        cumulative_score=5,
        latency_ms=85.0,
        effective_speed_mbps=12.4,
    )
    ctx.candidates = [cand]

    template = "{prefix}-{seq_id:04d} | {flag} {cc} | {isp} | {score}pts | {latency} | {eff_speed}"
    stage = RemarkStage(template=template, sync_to_db=False)
    res = await stage.execute(ctx)

    import urllib.parse

    updated_cand = res.candidates[0]
    expected_remark = "xflow_test-0042 | 🇩🇪 DE | Hetzner Online | 5pts | 85ms | 12.4M"
    assert updated_cand.node.remark == expected_remark
    assert expected_remark in urllib.parse.unquote(updated_cand.node.raw_uri)


@pytest.mark.asyncio
async def test_export_stage(test_context: PipelineContext, tmp_path: Path):
    """Test ExportStage text export, SQLite sync, and subrank leaderboard CSV."""
    ctx = test_context
    target_txt = tmp_path / "results" / "working.txt"
    subrank_csv = tmp_path / "results" / "subrank.csv"

    node = parse_uri("vless://u1@198.51.100.1:443?type=tcp&security=none#Node1")
    cand = NodeCandidate(node=node, seq_id=1, latency_ms=100.0)
    ctx.candidates = [cand]

    # Insert sample subrank probe into DB
    ctx.db.record_subrank_probe(
        source_url="https://example.com/sub",
        network="all",
        tested=20,
        alive=18,
        wilson_score=0.75,
    )

    stage = ExportStage(
        target_file=str(target_txt),
        sync_sqlite=True,
        export_subrank_csv=str(subrank_csv),
    )
    await stage.execute(ctx)

    # 1. Text file export check
    assert target_txt.is_file()
    content = target_txt.read_text(encoding="utf-8")
    assert cand.node.raw_uri in content

    # 2. SQLite sync check
    db_rec = ctx.db.get_node(cand.node_id)
    assert db_rec is not None
    assert db_rec.http_latency_ms == 100.0

    # 3. CSV leaderboard export check
    assert subrank_csv.is_file()
    csv_content = subrank_csv.read_text(encoding="utf-8")
    assert "https://example.com/sub" in csv_content
    assert "0.75" in csv_content


@pytest.mark.asyncio
async def test_end_to_end_pipeline_engine_phase3(test_context: PipelineContext, tmp_path: Path):
    """Verify that PipelineEngine runs an end-to-end multi-stage YAML-like workflow successfully."""
    ctx = test_context
    nodes_file = ctx.config.paths.nodes_file
    nodes_file.write_text(
        "vless://u1@198.51.100.1:443?type=tcp&security=none#NodeA\n"
        "vless://u2@198.51.100.2:443?type=tcp&security=none#NodeB\n",
        encoding="utf-8",
    )
    output_txt = tmp_path / "results" / "final.txt"

    workflow = WorkflowDefinition(
        name="test_workflow",
        pipeline=[
            {"stage": "ingest", "from": ["nodes"]},
            {"stage": "filter", "dedup_by": "fingerprint", "apply_blacklist": False, "require_valid_xray": False},
            {"stage": "remark", "template": "{prefix}-{seq_id:04d} | {cc} | {score}pts"},
            {"stage": "export", "target_file": str(output_txt), "sync_sqlite": True},
        ],
    )

    engine = PipelineEngine(
        config=ctx.config,
        db=ctx.db,
        event_bus=ctx.event_bus,
        xray_binary=ctx.xray_binary,
    )
    result_ctx = await engine.run_workflow(workflow)

    assert len(result_ctx.candidates) == 2
    assert output_txt.is_file()
    out_lines = [l for l in output_txt.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(out_lines) == 2
    assert "xflow_test-0001" in out_lines[0]
