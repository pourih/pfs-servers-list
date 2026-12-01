"""Unit tests for 'scratch' workflow modules: IP stability, GreyNoise reputation, two-pass retry, and auto-blacklisting."""
from __future__ import annotations

import asyncio
from pathlib import Path
import sys
import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from src.core.config import AppConfig
from src.core.config_builder import (
    build_batch_xray_config,
    build_outbound,
    clean_node_for_xray,
    is_node_valid_for_xray,
)
from src.data.db import Database
from src.events.bus import EventBus
from src.events.models import GreyNoiseProgress, StabilityProgress, SubrankProgress
from src.parser.fingerprint import BlacklistMatcher, append_to_blacklist
from src.parser.uri_parser import parse_uri
from src.pipeline.context import NodeCandidate, PipelineContext
from src.pipeline.engine import PipelineEngine
from src.pipeline.stages.geo import GeoLookupStage
from src.pipeline.stages.greynoise import GreyNoiseStage
from src.pipeline.stages.probe import BatchPingStage
from src.pipeline.stages.source_scorer import SourceScorerStage
from src.pipeline.stages.stability import IPStabilityStage
from src.cli.presenter import RichEventSubscriber
from rich.console import Console
import io


@pytest.fixture
def scratch_context(tmp_path: Path):
    db_file = tmp_path / "test.db"
    db = Database(str(db_file))
    event_bus = EventBus()
    config = AppConfig()
    config.paths.blacklist_file = tmp_path / "blacklist.txt"
    xray_name = "xray.exe" if sys.platform == "win32" else "xray"
    xray_bin = tmp_path / xray_name
    if sys.platform == "win32":
        xray_bin.write_text("@exit 0\n")
    else:
        xray_bin.write_text("#!/bin/sh\nexit 0\n")
        xray_bin.chmod(0o755)

    ctx = PipelineContext(
        config=config,
        db=db,
        event_bus=event_bus,
        xray_binary=xray_bin,
        workflow_name="scratch",
    )
    yield ctx
    db.close()


def test_append_to_blacklist_with_inline_comments(tmp_path: Path):
    """Verify that append_to_blacklist writes comments and BlacklistMatcher parses them correctly."""
    bl_file = tmp_path / "blacklist.txt"
    p1 = parse_uri("trojan://pass1@1.2.3.4:443#Node1")
    assert p1

    append_to_blacklist(bl_file, p1, reason="GreyNoise: Malicious")

    content = bl_file.read_text()
    assert "1.2.3.4  # GreyNoise: Malicious" in content
    assert p1.node_id in content

    # Verify BlacklistMatcher ignores the inline comment and blocks the IP and node_id
    matcher = BlacklistMatcher(bl_file)
    assert matcher.is_blacklisted(p1)

    p_same_ip = parse_uri("vless://uuid@1.2.3.4:8443#OtherNode")
    assert p_same_ip
    assert matcher.is_blacklisted(p_same_ip)


@pytest.mark.asyncio
async def test_batch_ping_two_pass_retry(scratch_context: PipelineContext):
    """Verify that BatchPingStage with two_pass=True retries failed nodes in Pass 2."""
    p1 = parse_uri("trojan://pass1@1.1.1.1:443#Node1")
    p2 = parse_uri("vless://uuid2@2.2.2.2:443?type=tcp#Node2")
    assert p1 and p2

    c1 = NodeCandidate(node=p1)
    c2 = NodeCandidate(node=p2)
    scratch_context.candidates = [c1, c2]

    stage = BatchPingStage(
        shuffle=True,
        two_pass=True,
        concurrency=2,
    )

    probe_attempts = {c1.node_id: 0, c2.node_id: 0}

    async def mock_ping(sem, port, cand=None):
        if cand:
            probe_attempts[cand.node_id] += 1
            # c1 passes on Pass 1; c2 fails Pass 1 but recovers on Pass 2!
            if cand.node_id == c1.node_id:
                return True, 50.0, None
            if cand.node_id == c2.node_id:
                if probe_attempts[cand.node_id] == 1:
                    return False, None, "Timeout"
                return True, 120.0, None
        return False, None, "Unknown"

    with patch.object(stage, "_ping_node", side_effect=mock_ping):
        with patch("src.pipeline.stages.probe.XrayBatchRunner") as mock_runner:
            mock_runner.return_value.__aenter__.return_value = MagicMock()
            mock_runner.return_value.__aexit__.return_value = None

            await stage.execute(scratch_context)

            # Both candidates should survive!
            assert len(scratch_context.candidates) == 2
            assert probe_attempts[c1.node_id] == 1
            assert probe_attempts[c2.node_id] == 2  # c2 was retried in Pass 2


@pytest.mark.asyncio
async def test_geo_lookup_auto_blacklist_banned_region(scratch_context: PipelineContext):
    """Verify that GeoLookupStage auto-blacklists nodes in blocked countries."""
    p1 = parse_uri("trojan://pass1@1.2.3.4:443#NodeIR")
    assert p1
    c1 = NodeCandidate(node=p1)
    scratch_context.candidates = [c1]

    stage = GeoLookupStage(
        blocked_countries=["IR"],
        auto_blacklist=True,
        check_google=False,
    )

    with patch.object(
        stage,
        "_resolve_candidate",
        new=AsyncMock(return_value={
            "exit_ip": "1.2.3.4",
            "country_code": "IR",
            "isp": "MCI",
            "is_blocked": True,
        }),
    ):
        with patch("src.pipeline.stages.geo.XrayBatchRunner") as mock_runner:
            mock_runner.return_value.__aenter__.return_value = MagicMock()
            mock_runner.return_value.__aexit__.return_value = None

            await stage.execute(scratch_context)

            # c1 dropped
            assert len(scratch_context.candidates) == 0

            # c1 added to blacklist file
            bl_content = scratch_context.config.paths.blacklist_file.read_text()
            assert "1.2.3.4" in bl_content
            assert "Banned Region: IR" in bl_content


@pytest.mark.asyncio
async def test_ip_stability_stage_detects_rotating_proxy(scratch_context: PipelineContext):
    """Verify that IPStabilityStage detects changing exit IPs and blacklists rotating nodes."""
    p1 = parse_uri("trojan://pass1@1.1.1.1:443#StaticNode")
    p2 = parse_uri("vless://uuid2@2.2.2.2:443#RotatingNode")
    assert p1 and p2

    c1 = NodeCandidate(node=p1)
    c2 = NodeCandidate(node=p2)
    scratch_context.candidates = [c1, c2]

    stage = IPStabilityStage(
        probes=2,
        interval_sec=0.01,
        auto_blacklist=True,
    )

    # c1 (port 20800) returns static, c2 (port 20801) returns rotating
    async def mock_stability(sem, port):
        if port % 2 != 0:
            return True, "2.2.2.2", "3.3.3.3"
        return False, "1.1.1.1", "1.1.1.1"

    with patch.object(stage, "_check_node_stability", side_effect=mock_stability):
        with patch("src.pipeline.stages.stability.XrayBatchRunner") as mock_runner:
            mock_runner.return_value.__aenter__.return_value = MagicMock()
            mock_runner.return_value.__aexit__.return_value = None

            events = []
            scratch_context.event_bus.subscribe(StabilityProgress, lambda e: events.append(e))

            await stage.execute(scratch_context)

            # Only static node survives
            assert len(scratch_context.candidates) == 1
            assert scratch_context.candidates[0].node_id == c1.node_id

            # Rotating node blacklisted
            bl_content = scratch_context.config.paths.blacklist_file.read_text()
            assert "Rotating Exit IP: 2.2.2.2 -> 3.3.3.3" in bl_content


@pytest.mark.asyncio
async def test_greynoise_stage_filtering(scratch_context: PipelineContext):
    """Verify that GreyNoiseStage drops malicious and Trust Level 3 noise while keeping clean nodes."""
    p_clean = parse_uri("trojan://clean@10.0.0.1:443#Clean")
    p_mal = parse_uri("vless://mal@10.0.0.2:443#Malicious")
    p_lvl3 = parse_uri("vless://lvl3@10.0.0.3:443#Level3Noise")
    assert p_clean and p_mal and p_lvl3

    c_clean = NodeCandidate(node=p_clean, exit_ip="10.0.0.1")
    c_mal = NodeCandidate(node=p_mal, exit_ip="10.0.0.2")
    c_lvl3 = NodeCandidate(node=p_lvl3, exit_ip="10.0.0.3")

    scratch_context.candidates = [c_clean, c_mal, c_lvl3]

    stage = GreyNoiseStage(
        drop_level_3_business=True,
        auto_blacklist=True,
    )

    port_order: list[int] = []

    async def mock_gn(sem, port):
        if port not in port_order:
            port_order.append(port)
        idx = port_order.index(port)
        if idx == 0:
            # Clean: not found / no noise
            return {"ip": "10.0.0.1", "status": "not_found", "noise": False}
        if idx == 1:
            # Malicious
            return {"ip": "10.0.0.2", "status": "found", "classification": "malicious", "noise": True}
        if idx == 2:
            # Noise with business trust level 3 (dirty per spec)
            return {
                "ip": "10.0.0.3",
                "status": "found",
                "classification": "unknown",
                "noise": True,
                "common_business_services": True,
                "trust_level": "3",
            }
        return None

    with patch.object(stage, "_query_greynoise", side_effect=mock_gn):
        with patch("src.pipeline.stages.greynoise.XrayBatchRunner") as mock_runner:
            mock_runner.return_value.__aenter__.return_value = MagicMock()
            mock_runner.return_value.__aexit__.return_value = None

            await stage.execute(scratch_context)

            # Only clean node survives
            assert len(scratch_context.candidates) == 1
            assert scratch_context.candidates[0].node_id == c_clean.node_id

            # Malicious and level 3 blacklisted
            bl_content = scratch_context.config.paths.blacklist_file.read_text()
            assert "GreyNoise: Malicious Activity" in bl_content
            assert "Business Trust Level 3" in bl_content


def test_scratch_yaml_preset_validation():
    """Verify that workflows/scratch.yaml parses and registers all 10 stages correctly."""
    repo_root = Path(__file__).resolve().parent.parent
    preset_path = (
        repo_root / "workflows" / "scratch.yaml"
        if (repo_root / "workflows" / "scratch.yaml").is_file()
        else (Path("workflows/scratch.yaml") if Path("workflows/scratch.yaml").is_file() else Path("xrayflow/workflows/scratch.yaml"))
    )
    assert preset_path.is_file()

    wf = PipelineEngine.load_workflow(preset_path)
    assert wf.name == "scratch"
    stages = wf.get_stages()
    assert len(stages) == 10

    stage_names = [s.stage for s in stages]
    expected = [
        "ingest",
        "filter",
        "batch_ping",
        "geo_lookup",
        "ip_stability",
        "filter",
        "greynoise_filter",
        "speed_tournament",
        "remark",
        "export",
    ]
    assert stage_names == expected

    ping_params = stages[2].params
    assert ping_params["two_pass"] is False
    assert ping_params["concurrency"] == 20
    assert ping_params["timeout_sec"] == 5.0

    geo_params = stages[3].params
    assert geo_params["require_google_match"] is False
    assert geo_params["drop_unresolved_google"] is False
    assert geo_params["filter_bad_google"] is True
    assert geo_params["auto_blacklist"] is True

    stability_params = stages[4].params
    assert stability_params["drop_unresolved"] is False
    assert stability_params["drop_ipv6"] is True
    assert stability_params["auto_blacklist"] is True


def test_reality_transport_validation_and_crash_prevention():
    """Verify that REALITY with invalid transport is rejected by validator and sanitized by config builder."""
    # 1. Invalid REALITY with WebSocket transport
    bad_ws_reality = parse_uri(
        "vless://18ce1302-4e37-4eac-bd4f-e3e0a983e589@45.76.98.127:443?type=ws&security=reality&pbk=LZR1ZQzdHDSdooxAImvxEjFIs-gebEP3zf0J6V3qVSI&sid=49fa0dad&sni=itunes.apple.com#Test"
    )
    assert bad_ws_reality is not None
    is_valid, reason = is_node_valid_for_xray(bad_ws_reality)
    assert is_valid is False
    assert "REALITY does not support 'ws' transport" in reason

    # Outbound builder must sanitize to TLS so Xray doesn't crash
    outbound = build_outbound(bad_ws_reality, tag="out-test")
    assert outbound["streamSettings"]["security"] == "tls"
    assert outbound["streamSettings"]["network"] == "ws"

    # 2. Invalid REALITY with TCP HTTP header obfuscation
    bad_tcp_http_reality = parse_uri(
        "vless://18ce1302-4e37-4eac-bd4f-e3e0a983e589@45.76.98.127:443?type=tcp&headerType=http&security=reality&pbk=LZR1ZQzdHDSdooxAImvxEjFIs-gebEP3zf0J6V3qVSI#Test2"
    )
    assert bad_tcp_http_reality is not None
    is_valid_http, reason_http = is_node_valid_for_xray(bad_tcp_http_reality)
    assert is_valid_http is False
    assert "REALITY does not support" in reason_http

    # 3. Valid REALITY transports: RAW (tcp), gRPC, and xhttp
    valid_tcp = parse_uri(
        "vless://18ce1302-4e37-4eac-bd4f-e3e0a983e589@45.76.98.127:443?type=tcp&security=reality&pbk=LZR1ZQzdHDSdooxAImvxEjFIs-gebEP3zf0J6V3qVSI#ValidTCP"
    )
    assert valid_tcp is not None
    ok, _ = is_node_valid_for_xray(valid_tcp)
    assert ok is True

    valid_grpc = parse_uri(
        "vless://18ce1302-4e37-4eac-bd4f-e3e0a983e589@45.76.98.127:443?type=grpc&security=reality&pbk=LZR1ZQzdHDSdooxAImvxEjFIs-gebEP3zf0J6V3qVSI#ValidGRPC"
    )
    assert valid_grpc is not None
    ok, _ = is_node_valid_for_xray(valid_grpc)
    assert ok is True

    valid_xhttp = parse_uri(
        "vless://18ce1302-4e37-4eac-bd4f-e3e0a983e589@45.76.98.127:443?type=xhttp&security=reality&pbk=LZR1ZQzdHDSdooxAImvxEjFIs-gebEP3zf0J6V3qVSI#ValidXHTTP"
    )
    assert valid_xhttp is not None
    ok, _ = is_node_valid_for_xray(valid_xhttp)
    assert ok is True


@pytest.mark.asyncio
async def test_ip_stability_unresolved_handling(scratch_context: PipelineContext):
    """Verify that IPStabilityStage drops unresolved candidates when drop_unresolved=True and keeps them when False."""
    p_unres = parse_uri("trojan://pass@1.1.1.1:443#UnresolvedNode")
    assert p_unres
    c_unres = NodeCandidate(node=p_unres)
    scratch_context.candidates = [c_unres]

    stage_drop = IPStabilityStage(drop_unresolved=True)
    async def mock_unresolved(sem, port):
        return False, "", ""

    with patch.object(stage_drop, "_check_node_stability", side_effect=mock_unresolved):
        with patch("src.pipeline.stages.stability.XrayBatchRunner") as mock_runner:
            mock_runner.return_value.__aenter__.return_value = MagicMock()
            mock_runner.return_value.__aexit__.return_value = None

            await stage_drop.execute(scratch_context)
            assert len(scratch_context.candidates) == 0
            assert c_unres.is_dead is True
            # Unresolved nodes must not be blacklisted
            if scratch_context.config.paths.blacklist_file.exists():
                bl_content = scratch_context.config.paths.blacklist_file.read_text()
                assert "Unresolved" not in bl_content

    # Now test with drop_unresolved=False
    c_keep = NodeCandidate(node=p_unres)
    scratch_context.candidates = [c_keep]
    stage_keep = IPStabilityStage(drop_unresolved=False)

    with patch.object(stage_keep, "_check_node_stability", side_effect=mock_unresolved):
        with patch("src.pipeline.stages.stability.XrayBatchRunner") as mock_runner:
            mock_runner.return_value.__aenter__.return_value = MagicMock()
            mock_runner.return_value.__aexit__.return_value = None

            await stage_keep.execute(scratch_context)
            assert len(scratch_context.candidates) == 1
            assert c_keep.is_dead is False





@pytest.mark.asyncio
async def test_greynoise_unverified_handling(scratch_context: PipelineContext):
    """Verify that GreyNoiseStage drops unverified candidates when drop_unverified=True and keeps them when False."""
    p_unver = parse_uri("trojan://pass@2.2.2.2:443#UnverifiedNode")
    assert p_unver
    c_unver = NodeCandidate(node=p_unver, exit_ip="2.2.2.2")
    scratch_context.candidates = [c_unver]

    stage_drop = GreyNoiseStage(drop_unverified=True)

    with patch.object(stage_drop, "_query_greynoise", new=AsyncMock(return_value=None)):
        with patch("src.pipeline.stages.greynoise.XrayBatchRunner") as mock_runner:
            mock_runner.return_value.__aenter__.return_value = MagicMock()
            mock_runner.return_value.__aexit__.return_value = None

            await stage_drop.execute(scratch_context)
            assert len(scratch_context.candidates) == 0
            assert c_unver.is_dead is True
            # Unverified must NOT be written to permanent blacklist
            if scratch_context.config.paths.blacklist_file.exists():
                bl_content = scratch_context.config.paths.blacklist_file.read_text()
                assert "Unverified" not in bl_content
                assert "Unreachable" not in bl_content

    # Now test with drop_unverified=False
    c_keep = NodeCandidate(node=p_unver, exit_ip="2.2.2.2")
    scratch_context.candidates = [c_keep]
    stage_keep = GreyNoiseStage(drop_unverified=False)

    with patch.object(stage_keep, "_query_greynoise", new=AsyncMock(return_value=None)):
        with patch("src.pipeline.stages.greynoise.XrayBatchRunner") as mock_runner:
            mock_runner.return_value.__aenter__.return_value = MagicMock()
            mock_runner.return_value.__aexit__.return_value = None

            await stage_keep.execute(scratch_context)
            assert len(scratch_context.candidates) == 1
            assert c_keep.is_dead is False


@pytest.mark.asyncio
async def test_ip_stability_detects_exit_ip_rotation_across_rounds(scratch_context: PipelineContext):
    """Verify that if a node had exit_ip='1.1.1.1' from Round 1, and returns '2.2.2.2' in Round 2, it is dropped & blacklisted."""
    p_node = parse_uri("trojan://pass@1.2.3.4:443#RoundTestNode")
    assert p_node
    # Candidate survived round 1 with exit_ip="1.1.1.1"
    c_node = NodeCandidate(node=p_node, exit_ip="1.1.1.1")
    scratch_context.candidates = [c_node]

    stage_round2 = IPStabilityStage(drop_unresolved=True, auto_blacklist=True)

    # In round 2, proxy returns "2.2.2.2" on both probes (internally static within round 2, but changed across rounds!)
    async def mock_round2(sem, port):
        return False, "2.2.2.2", "2.2.2.2"

    with patch.object(stage_round2, "_check_node_stability", side_effect=mock_round2):
        with patch("src.pipeline.stages.stability.XrayBatchRunner") as mock_runner:
            mock_runner.return_value.__aenter__.return_value = MagicMock()
            mock_runner.return_value.__aexit__.return_value = None

            await stage_round2.execute(scratch_context)
            assert len(scratch_context.candidates) == 0
            assert c_node.is_dead is True
            bl_content = scratch_context.config.paths.blacklist_file.read_text()
            assert "Rotating Exit IP: 1.1.1.1 -> 2.2.2.2" in bl_content


@pytest.mark.asyncio
async def test_shared_input_and_output_file_handling(scratch_context: PipelineContext, tmp_path: Path):
    """Verify that IngestStage reads from 'input' and ExportStage writes to 'output' seamlessly."""
    from src.pipeline.stages.ingest import IngestStage
    from src.pipeline.stages.export import ExportStage

    input_file = tmp_path / "input.txt"
    output_file = tmp_path / "output.txt"
    input_file.write_text("trojan://pass@5.5.5.5:443#InputNode\n", encoding="utf-8")

    scratch_context.config.paths.input_file = input_file
    scratch_context.config.paths.output_file = output_file

    # 1. Ingest from "input"
    ingest = IngestStage(from_sources=["input"], sync_to_db=False)
    await ingest.execute(scratch_context)
    assert len(scratch_context.candidates) == 1
    assert scratch_context.candidates[0].node.address == "5.5.5.5"

    # 2. Export to "output"
    export = ExportStage(target_file="output", sync_sqlite=False)
    await export.execute(scratch_context)
    assert output_file.is_file()
    assert "trojan://pass@5.5.5.5:443" in output_file.read_text(encoding="utf-8")


def test_db_reset_alive_node_scores(tmp_path: Path):
    """Verify that reset_alive_node_scores resets scores for alive nodes and keeps dead nodes dead."""
    from src.data.models import NodeRecord

    db = Database(tmp_path / "test_reset.db")

    alive_node = NodeRecord(
        node_id="alive1",
        raw_uri="trojan://pass@1.1.1.1:443#Alive",
        protocol="trojan",
        server_address="1.1.1.1",
        port=443,
        cumulative_score=15,
        current_tournament_rank=1,
        is_dead=0,
    )
    dead_node = NodeRecord(
        node_id="dead1",
        raw_uri="trojan://pass@2.2.2.2:443#Dead",
        protocol="trojan",
        server_address="2.2.2.2",
        port=443,
        cumulative_score=10,
        current_tournament_rank=3,
        is_dead=1,
    )
    db.upsert_node(alive_node)
    db.upsert_node(dead_node)

    # Add scores history
    db.increment_node_score("alive1", points=5, reason="t1")
    db.increment_node_score("dead1", points=5, reason="t1")

    # Reset alive scores
    affected = db.reset_alive_node_scores()
    assert affected == 1

    rec_alive = db.get_node("alive1")
    rec_dead = db.get_node("dead1")

    assert rec_alive is not None and rec_alive.cumulative_score == 0
    assert rec_alive.current_tournament_rank is None
    assert rec_alive.is_dead == 0

    # Dead node MUST remain dead and untouched
    assert rec_dead is not None and rec_dead.is_dead == 1
    assert rec_dead.cumulative_score == 15  # 10 + 5 points awarded
    db.close()


def test_cli_clean_scores_command(tmp_path: Path):
    """Verify that 'clean-scores' CLI command executes and resets alive node scores."""
    from src.cli.main import main
    from src.data.models import NodeRecord
    import yaml

    db_path = tmp_path / "xrayflow.db"
    db = Database(db_path)

    node = NodeRecord(
        node_id="alive_cli",
        raw_uri="trojan://pass@3.3.3.3:443#CliAlive",
        protocol="trojan",
        server_address="3.3.3.3",
        port=443,
        cumulative_score=20,
        is_dead=0,
    )
    db.upsert_node(node)

    cfg_file = tmp_path / "config.yaml"
    cfg_data = {
        "paths": {
            "database_path": db_path.as_posix(),
            "input_file": (tmp_path / "input.txt").as_posix(),
            "output_file": (tmp_path / "output.txt").as_posix(),
        }
    }
    cfg_file.write_text(yaml.dump(cfg_data), encoding="utf-8")

    # Execute clean-scores
    rc = main(["--config", str(cfg_file), "clean-scores"])
    assert rc == 0

    updated = db.get_node("alive_cli")
    assert updated is not None
    assert updated.cumulative_score == 0
    db.close()


@pytest.mark.asyncio
async def test_geo_lookup_drops_and_blacklists_mismatched_google_region(scratch_context: PipelineContext):
    """Verify that GeoLookupStage drops & blacklists nodes where Google country differs from GeoIP country."""
    p_node = parse_uri("trojan://pass@4.4.4.4:443#MismatchNode")
    assert p_node
    c_node = NodeCandidate(node=p_node)
    scratch_context.candidates = [c_node]

    stage = GeoLookupStage(
        check_google=True,
        require_google_match=True,
        auto_blacklist=True,
        blocked_countries=[],
    )

    with patch.object(
        stage,
        "_resolve_candidate",
        new=AsyncMock(return_value={
            "exit_ip": "4.4.4.4",
            "country_code": "DE",
            "isp": "Hetzner",
            "google_country": "US",
            "is_google_bad": False,
            "is_blocked": False,
        }),
    ):
        with patch("src.pipeline.stages.geo.XrayBatchRunner") as mock_runner:
            mock_runner.return_value.__aenter__.return_value = MagicMock()
            mock_runner.return_value.__aexit__.return_value = None

            await stage.execute(scratch_context)
            assert len(scratch_context.candidates) == 0
            assert c_node.is_dead is True
            bl_content = scratch_context.config.paths.blacklist_file.read_text()
            assert "Geo Mismatch: GeoIP (DE) != Google (US)" in bl_content


@pytest.mark.asyncio
async def test_greynoise_skip_known_smart_caching(scratch_context: PipelineContext):
    """Verify that GreyNoiseStage with skip_known=True uses cached reputation and skips Xray probing."""
    p_clean = parse_uri("trojan://pass1@1.1.1.1:443#CachedClean")
    p_dirty = parse_uri("trojan://pass2@2.2.2.2:443#CachedDirty")
    p_fresh = parse_uri("trojan://pass3@3.3.3.3:443#FreshProbe")
    assert p_clean and p_dirty and p_fresh

    c_clean = NodeCandidate(node=p_clean, exit_ip="1.1.1.1")
    c_dirty = NodeCandidate(node=p_dirty, exit_ip="2.2.2.2")
    c_fresh = NodeCandidate(node=p_fresh, exit_ip="3.3.3.3")

    # Seed SQLite reputation cache
    scratch_context.db.set_cached_greynoise("1.1.1.1", {
        "ip": "1.1.1.1",
        "is_dirty": False,
        "dirty_reason": "",
    })
    scratch_context.db.set_cached_greynoise("2.2.2.2", {
        "ip": "2.2.2.2",
        "is_dirty": True,
        "dirty_reason": "GreyNoise: Malicious Activity",
    })

    scratch_context.candidates = [c_clean, c_dirty, c_fresh]

    stage = GreyNoiseStage(
        skip_known=True,
        drop_unverified=False,
        auto_blacklist=True,
    )

    probed_ports: list[int] = []

    async def mock_gn(sem, port):
        probed_ports.append(port)
        return {"ip": "3.3.3.3", "status": "not_found", "noise": False}

    with patch.object(stage, "_query_greynoise", side_effect=mock_gn):
        with patch("src.pipeline.stages.greynoise.XrayBatchRunner") as mock_runner:
            mock_runner.return_value.__aenter__.return_value = MagicMock()
            mock_runner.return_value.__aexit__.return_value = None

            events = []
            scratch_context.event_bus.subscribe(GreyNoiseProgress, lambda e: events.append(e))

            await stage.execute(scratch_context)

            # 1 probed candidate (c_fresh) only
            assert len(probed_ports) == 1

            # Surviving candidates: c_clean and c_fresh
            assert len(scratch_context.candidates) == 2
            surviving_ids = [c.node_id for c in scratch_context.candidates]
            assert c_clean.node_id in surviving_ids
            assert c_fresh.node_id in surviving_ids
            assert c_dirty.node_id not in surviving_ids
            assert c_dirty.is_dead is True

            # Cached events vs resolved events
            cached_events = [e for e in events if e.cached]
            probed_events = [e for e in events if not e.cached]
            assert len(cached_events) == 2
            assert len(probed_events) == 1
            assert probed_events[0].node_id == c_fresh.node_id


@pytest.mark.asyncio
async def test_greynoise_skip_known_false_forces_fresh_probe(scratch_context: PipelineContext):
    """Verify that GreyNoiseStage with skip_known=False forces fresh probing even if cache entry exists."""
    p_node = parse_uri("trojan://pass@1.1.1.1:443#NodeToRefresh")
    assert p_node
    c_node = NodeCandidate(node=p_node, exit_ip="1.1.1.1")

    # Seed cache as clean
    scratch_context.db.set_cached_greynoise("1.1.1.1", {
        "ip": "1.1.1.1",
        "is_dirty": False,
        "dirty_reason": "",
    })

    scratch_context.candidates = [c_node]

    # Run with skip_known=False; fresh query returns dirty
    stage = GreyNoiseStage(
        skip_known=False,
        auto_blacklist=True,
    )

    probe_called = False

    async def mock_gn(sem, port):
        nonlocal probe_called
        probe_called = True
        return {
            "ip": "1.1.1.1",
            "status": "found",
            "classification": "malicious",
            "noise": True,
        }

    with patch.object(stage, "_query_greynoise", side_effect=mock_gn):
        with patch("src.pipeline.stages.greynoise.XrayBatchRunner") as mock_runner:
            mock_runner.return_value.__aenter__.return_value = MagicMock()
            mock_runner.return_value.__aexit__.return_value = None

            events = []
            scratch_context.event_bus.subscribe(GreyNoiseProgress, lambda e: events.append(e))

            await stage.execute(scratch_context)

            assert probe_called is True
            assert len(scratch_context.candidates) == 0
            assert c_node.is_dead is True
            assert len(events) == 1
            assert events[0].cached is False
            assert events[0].is_dirty is True


@pytest.mark.asyncio
async def test_source_scorer_emits_subrank_progress_and_presenter_renders(scratch_context: PipelineContext):
    """Verify that SourceScorerStage publishes SubrankProgress for each subscription and presenter displays it."""
    out_buf = io.StringIO()
    console = Console(file=out_buf, force_terminal=False, width=120)
    subscriber = RichEventSubscriber(console=console)
    subscriber.attach(scratch_context.event_bus)

    node_remote1 = NodeCandidate(
        node=parse_uri("vless://u1@1.1.1.1:443?type=tcp#N1"),
        source_url="https://sub-alpha.com/v2ray",
    )
    node_remote2 = NodeCandidate(
        node=parse_uri("vless://u2@2.2.2.2:443?type=tcp#N2"),
        source_url="https://sub-beta.com/v2ray",
    )
    node_local = NodeCandidate(
        node=parse_uri("vless://u3@3.3.3.3:443?type=tcp#N3"),
        source_url="local_file.txt",
    )

    scratch_context.candidates = [node_remote1, node_remote2, node_local]

    events: list[SubrankProgress] = []
    scratch_context.event_bus.subscribe(SubrankProgress, lambda e: events.append(e))

    stage = SourceScorerStage(sample_size=10, record_subrank=False)

    # Mock probe: alpha has alive nodes, beta has 0 alive
    async def mock_probe(ctx, sample):
        src = sample[0].source_url
        if "alpha" in src:
            return len(sample), {c.node_id for c in sample}
        return 0, set()

    with patch.object(stage, "_probe_sample", side_effect=mock_probe):
        await stage.execute(scratch_context)

    # 3 sources total -> 3 SubrankProgress events
    assert len(events) == 3
    urls = [e.source_url for e in events]
    assert "local_file.txt" in urls
    assert "https://sub-alpha.com/v2ray" in urls
    assert "https://sub-beta.com/v2ray" in urls

    output = out_buf.getvalue()
    assert "sub-alpha.com" in output
    assert "sub-beta.com" in output
    assert "local_file.txt" in output
    assert "PASS" in output
    assert "DEAD" in output
    assert "LOCAL" in output


@pytest.mark.asyncio
async def test_geo_lookup_relaxed_google_keeps_mismatch_and_unresolved_but_blocks_bad(
    scratch_context: PipelineContext,
):
    """Verify GeoLookupStage with relaxed Google flags keeps mismatch/unresolved while blocking banned/bad nodes."""
    p_mismatch = parse_uri("trojan://pass1@1.1.1.1:443#MismatchOK")
    p_unres = parse_uri("trojan://pass2@2.2.2.2:443#GoogleUnresolvedOK")
    p_bad = parse_uri("trojan://pass3@3.3.3.3:443#GoogleBadDrop")
    p_banned = parse_uri("trojan://pass4@4.4.4.4:443#BannedCountryDrop")
    assert p_mismatch and p_unres and p_bad and p_banned

    c_mismatch = NodeCandidate(node=p_mismatch)
    c_unres = NodeCandidate(node=p_unres)
    c_bad = NodeCandidate(node=p_bad)
    c_banned = NodeCandidate(node=p_banned)
    scratch_context.candidates = [c_mismatch, c_unres, c_bad, c_banned]

    stage = GeoLookupStage(
        check_google=True,
        filter_bad_google=True,
        require_google_match=False,
        drop_unresolved_google=False,
        blocked_countries=["IR", "RU", "CN", "HK"],
        auto_blacklist=True,
    )

    port_results = {
        20800: {
            "exit_ip": "1.1.1.1",
            "country_code": "DE",
            "isp": "Hetzner",
            "google_country": "US",
            "is_google_bad": False,
            "is_blocked": False,
        },
        20801: {
            "exit_ip": "2.2.2.2",
            "country_code": "NL",
            "isp": "DigitalOcean",
            "google_country": "",
            "is_google_bad": False,
            "is_blocked": False,
        },
        20802: {
            "exit_ip": "3.3.3.3",
            "country_code": "US",
            "isp": "BadISP",
            "google_country": "US",
            "is_google_bad": True,
            "is_blocked": True,
        },
        20803: {
            "exit_ip": "4.4.4.4",
            "country_code": "HK",
            "isp": "HKISP",
            "google_country": "HK",
            "is_google_bad": False,
            "is_blocked": True,
        },
    }

    async def mock_resolve(sem, geo_service, port):
        return port_results[port]

    with patch.object(stage, "_resolve_candidate", side_effect=mock_resolve):
        with patch("src.pipeline.stages.geo.XrayBatchRunner") as mock_runner:
            mock_runner.return_value.__aenter__.return_value = MagicMock()
            mock_runner.return_value.__aexit__.return_value = None

            await stage.execute(scratch_context)

    surviving_ids = {c.node_id for c in scratch_context.candidates}
    assert surviving_ids == {c_mismatch.node_id, c_unres.node_id}
    assert c_mismatch.is_dead is False
    assert c_unres.is_dead is False
    assert c_bad.is_dead is True
    assert c_banned.is_dead is True

    bl_content = scratch_context.config.paths.blacklist_file.read_text()
    assert "1.1.1.1" not in bl_content
    assert "2.2.2.2" not in bl_content
    assert "3.3.3.3" in bl_content
    assert "4.4.4.4" in bl_content









