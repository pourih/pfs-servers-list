"""Unit and regression tests verifying pipeline robustness, filter observability,
GreyNoise precision filtering, strict Google geolocation, and strike purging."""
from __future__ import annotations

import asyncio
from pathlib import Path
import sys
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from rich.console import Console

XRAYFLOW_ROOT = Path(__file__).resolve().parent.parent
if str(XRAYFLOW_ROOT) not in sys.path:
    sys.path.insert(0, str(XRAYFLOW_ROOT))

from src.cli.presenter import RichEventSubscriber
from src.core.config import AppConfig
from src.data.db import Database
from src.events.bus import EventBus
from src.events.models import FilterBreakdown
from src.parser.uri_parser import parse_uri
from src.pipeline.context import NodeCandidate, PipelineContext
from src.pipeline.engine import PipelineEngine
from src.pipeline.stages.filter import FilterStage
from src.pipeline.stages.geo import GeoLookupStage
from src.pipeline.stages.greynoise import GreyNoiseStage
from src.pipeline.stages.speed import SpeedTournamentStage


@pytest.fixture
def base_context(tmp_path: Path):
    db_file = tmp_path / "test.db"
    db = Database(str(db_file))
    event_bus = EventBus()
    config = AppConfig()
    config.paths.blacklist_file = tmp_path / "blacklist.txt"
    config.paths.blacklist_file.write_text("10.0.0.1\n# comment\n", encoding="utf-8")
    xray_name = "xray.exe" if sys.platform == "win32" else "xray"
    fake_xray = tmp_path / xray_name
    fake_xray.touch(mode=0o755)

    ctx = PipelineContext(
        config=config,
        db=db,
        event_bus=event_bus,
        xray_binary=fake_xray,
        workflow_name="test_robustness",
    )
    yield ctx
    db.close()


@pytest.mark.asyncio
async def test_filter_stage_emits_breakdown_event(base_context: PipelineContext):
    """Verify that FilterStage records and publishes accurate drop reasons."""
    # Node 1: Excluded protocol (trojan)
    c1 = NodeCandidate(node=parse_uri("trojan://password@1.1.1.1:443#TrojanNode"))
    # Node 2: Marked dead
    c2 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@2.2.2.2:8388#DeadNode"), is_dead=True)
    # Node 3: Blacklisted (10.0.0.1)
    c3 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@10.0.0.1:8388#BlacklistNode"))
    # Node 4 & 5: Duplicate fingerprint
    c4 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@3.3.3.3:8388#NodeA"))
    c5 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@3.3.3.3:8388#NodeB"))
    # Node 6: Clean survivor
    c6 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@4.4.4.4:8388#Survivor"))

    base_context.candidates = [c1, c2, c3, c4, c5, c6]

    breakdown_events: list[FilterBreakdown] = []
    base_context.event_bus.subscribe(FilterBreakdown, lambda ev: breakdown_events.append(ev))

    stage = FilterStage(
        dedup_by="fingerprint",
        apply_blacklist=True,
        drop_dead=True,
        require_valid_xray=True,
        exclude_protocols=["trojan"],
    )

    res_ctx = await stage.execute(base_context)

    assert len(res_ctx.candidates) == 2  # c4 (or c5) and c6
    assert len(breakdown_events) == 1

    ev = breakdown_events[0]
    assert ev.total_in == 6
    assert ev.retained == 2
    assert ev.dropped == 4
    assert ev.reasons.get("excluded_protocol") == 1
    assert ev.reasons.get("marked_dead") == 1
    assert ev.reasons.get("blacklisted") == 1
    assert ev.reasons.get("duplicate") == 1


def test_presenter_fixed_width_progress_bar():
    """Verify CIEventSubscriber renders FilterBreakdown cleanly without transient live spinner state."""
    console = Console(record=True, width=120)
    presenter = RichEventSubscriber(console=console)

    presenter.on_filter_breakdown(
        FilterBreakdown(
            stage_name="filter",
            total_in=100,
            retained=40,
            dropped=60,
            reasons={"duplicate": 40, "blacklisted": 20},
        )
    )
    presenter.close()

    output = console.export_text()
    assert "Filter Breakdown" in output
    assert "Duplicate" in output
    assert "40" in output
    assert "Blacklisted" in output
    assert "20" in output


@pytest.mark.asyncio
async def test_geo_lookup_strict_google_country_enforcement(base_context: PipelineContext):
    """Verify that nodes without Google country detection are blocked and dropped."""
    stage = GeoLookupStage(
        skip_known=False,
        check_google=True,
        require_google_match=True,
        drop_unresolved_google=True,
        blocked_countries=["IR", "RU"],
    )

    # 1. Matching candidate (DE / DE)
    c1 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.1.1.1:8388#Matching"))
    # 2. Google undetected / None
    c2 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@2.2.2.2:8388#Undetected"))
    # 3. Geo mismatch (DE / US)
    c3 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@3.3.3.3:8388#Mismatch"))

    base_context.candidates = [c1, c2, c3]

    base_p = base_context.config.xray.base_socks_port

    async def mock_resolve_candidate(sem, geo_service, port):
        # Return mocked geo data
        if port == base_p:
            return {"country_code": "DE", "google_country": "DE", "isp": "GoodISP", "exit_ip": "1.1.1.1"}
        elif port == base_p + 1:
            return {"country_code": "DE", "google_country": None, "isp": "NoGoogleISP", "exit_ip": "2.2.2.2"}
        else:
            return {"country_code": "DE", "google_country": "US", "isp": "MismatchISP", "exit_ip": "3.3.3.3"}

    class MockBatchRunner:
        def __init__(self, *args, **kwargs):
            pass
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            pass

    with patch("src.pipeline.stages.geo.XrayBatchRunner", MockBatchRunner), \
         patch.object(stage, "_resolve_candidate", side_effect=mock_resolve_candidate):
        res_ctx = await stage.execute(base_context)

    # Only c1 should survive; c2 (no google country) and c3 (mismatch) dropped
    assert len(res_ctx.candidates) == 1
    assert res_ctx.candidates[0].node_id == c1.node_id


def test_greynoise_vpn_detection_drops_node():
    """Verify that nodes flagged with commercial VPN markers are evaluated as dirty."""
    stage = GreyNoiseStage(drop_vpn=True)

    # VPN flagged
    is_dirty, reason = stage._evaluate_greynoise_data({
        "ip": "167.88.63.99",
        "vpn": True,
        "vpn_service": "NordVPN",
        "classification": "benign",
        "noise": False,
    })
    assert is_dirty is True
    assert "Commercial VPN Detected (NordVPN)" in reason

    # Clean non-VPN
    is_dirty_clean, _ = stage._evaluate_greynoise_data({
        "ip": "1.2.3.4",
        "vpn": False,
        "classification": "benign",
        "noise": False,
    })
    assert is_dirty_clean is False


def test_greynoise_trust_level_3_dropped_even_without_noise():
    """Verify that Business Trust Level 3 is dropped even if noise=False."""
    stage = GreyNoiseStage(drop_level_3_business=True)

    is_dirty, reason = stage._evaluate_greynoise_data({
        "ip": "104.238.140.45",
        "common_business_services": True,
        "trust_level": "3",
        "noise": False,
    })
    assert is_dirty is True
    assert "Business Trust Level 3" in reason


def test_greynoise_trust_level_2_dropped_when_noise_is_true():
    """Verify that Trust Level 2 nodes observed scanning (noise=True) are dropped."""
    stage = GreyNoiseStage()

    is_dirty, reason = stage._evaluate_greynoise_data({
        "ip": "84.17.41.2",
        "common_business_services": True,
        "trust_level": "2",
        "noise": True,
        "classification": "unknown",
    })
    assert is_dirty is True
    assert "Trust Level 2" in reason


def test_greynoise_trust_level_1_with_noise_accepted():
    """Verify that high-trust Level 1 services (e.g. Cloudflare DNS) are accepted even if noise=True."""
    stage = GreyNoiseStage()

    is_dirty, _ = stage._evaluate_greynoise_data({
        "ip": "1.1.1.1",
        "common_business_services": True,
        "trust_level": "1",
        "noise": True,
        "classification": "benign",
    })
    assert is_dirty is False


@pytest.mark.asyncio
async def test_exit_ip_deduplication_collapses_multiple_nodes(base_context: PipelineContext):
    """Verify that multiple nodes sharing the same exit IP are collapsed to the fastest single candidate."""
    # 3 nodes with same exit IP (84.17.41.2), different latencies
    c1 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.1.1.1:8388#Node1"), exit_ip="84.17.41.2", latency_ms=120.0)
    c2 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@domain.example.com:8388#Node2"), exit_ip="84.17.41.2", latency_ms=45.0)  # Fastest
    c3 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@3.3.3.3:8388#Node3"), exit_ip="84.17.41.2", latency_ms=80.0)

    # 1 node with distinct exit IP (1.2.3.4)
    c4 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@4.4.4.4:8388#Distinct"), exit_ip="1.2.3.4", latency_ms=60.0)

    base_context.candidates = [c1, c2, c3, c4]

    stage = FilterStage(dedup_by="exit_ip")
    res_ctx = await stage.execute(base_context)

    assert len(res_ctx.candidates) == 2
    exit_ips = [c.exit_ip for c in res_ctx.candidates]
    assert "84.17.41.2" in exit_ips
    assert "1.2.3.4" in exit_ips

    # Ensure the fastest candidate (c2, latency 45.0) was retained for 84.17.41.2
    surviving_84 = next(c for c in res_ctx.candidates if c.exit_ip == "84.17.41.2")
    assert surviving_84.latency_ms == 45.0
    assert surviving_84.node_id == c2.node_id


@pytest.mark.asyncio
async def test_speed_tournament_purges_three_strike_dead_nodes(base_context: PipelineContext):
    """Verify that candidates reaching 3 strikes are purged from active pipeline candidates."""
    c_fail_strike3 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.1.1.1:8388#DeadOnStrike3"))
    c_fail_strike1 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@2.2.2.2:8388#SurvivesWith0Pts"))
    c_pass = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@3.3.3.3:8388#PassedCandidate"))

    base_context.candidates = [c_fail_strike3, c_fail_strike1, c_pass]

    # Pre-populate DB with 2 strikes for c_fail_strike3 so next failure makes it strike 3 (is_dead = 1)
    base_context.db.upsert_node(c_fail_strike3.to_node_record())
    base_context.db.record_strike(c_fail_strike3.node_id, max_strikes=3)
    base_context.db.record_strike(c_fail_strike3.node_id, max_strikes=3)

    # Populate c_fail_strike1 with 0 strikes
    base_context.db.upsert_node(c_fail_strike1.to_node_record())
    # Populate c_pass
    base_context.db.upsert_node(c_pass.to_node_record())

    stage = SpeedTournamentStage(
        min_speed_mbps=1.0,
        max_rounds=1,
        max_strikes=3,
    )

    base_p = base_context.config.xray.base_socks_port

    async def mock_test_node_speed(sem, port):
        if port == base_p:
            return 0.0  # c_fail_strike3 fails
        elif port == base_p + 1:
            return 0.0  # c_fail_strike1 fails (strike 1)
        else:
            return 5.0  # c_pass succeeds

    class MockBatchRunner:
        def __init__(self, *args, **kwargs):
            pass
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            pass

    with patch("src.pipeline.stages.speed.XrayBatchRunner", MockBatchRunner), \
         patch.object(stage, "_test_node_speed", side_effect=mock_test_node_speed):
        res_ctx = await stage.execute(base_context)

    survivor_ids = [c.node_id for c in res_ctx.candidates]
    # c_fail_strike3 reached 3 strikes -> must be absent
    assert c_fail_strike3.node_id not in survivor_ids
    # c_fail_strike1 only reached 1 strike -> retained with 0 pts
    assert c_fail_strike1.node_id in survivor_ids
    # c_pass passed -> retained
    assert c_pass.node_id in survivor_ids
    assert len(res_ctx.candidates) == 2


def test_is_node_valid_for_xray_rejects_malformed_uuids():
    """Verify that nodes with non-UUID identifiers for VLESS/VMess are rejected before launching Xray."""
    from src.core.config_builder import is_node_valid_for_xray

    # Exact offending node from user terminal
    bad_vless_7char = parse_uri(
        "vless://f200126-5865-4980-b6dd-2211dbaadf10@fr5-speedtest.tools.gcore.com:443?path=%2F%3Fed%3D2560&security=tls&encryption=none&host=9.gcr.dns04.com&fp=chrome&type=ws&sni=gcore.lu#test"
    )
    is_valid, reason = is_node_valid_for_xray(bad_vless_7char)
    assert not is_valid
    assert "Invalid UUID for VLESS" in reason

    # Telegram alias instead of UUID
    bad_vless_alias = parse_uri("vless://telegram-id-ArV2ray@1.2.3.4:443?security=tls#alias")
    is_valid, reason = is_node_valid_for_xray(bad_vless_alias)
    assert not is_valid
    assert "Invalid UUID for VLESS" in reason

    # Valid UUID VLESS
    valid_vless = parse_uri("vless://f2001260-5865-4980-b6dd-2211dbaadf10@1.2.3.4:443?security=tls#valid")
    is_valid, reason = is_node_valid_for_xray(valid_vless)
    assert is_valid
    assert reason == ""


@pytest.mark.asyncio
async def test_batch_ping_isolates_xray_batch_startup_error(base_context: PipelineContext):
    """Verify that a batch startup failure does not crash the entire batch_ping stage."""
    from src.pipeline.stages.probe import BatchPingStage

    c1 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@1.1.1.1:8388#Node1"))
    c2 = NodeCandidate(node=parse_uri("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@2.2.2.2:8388#Node2"))
    base_context.candidates = [c1, c2]

    stage = BatchPingStage(batch_size=2, two_pass=False)

    class FailingBatchRunner:
        def __init__(self, *args, **kwargs):
            pass
        async def __aenter__(self):
            raise RuntimeError("Xray exited prematurely with return code 23.")
        async def __aexit__(self, *args):
            pass

    with patch("src.pipeline.stages.probe.XrayBatchRunner", FailingBatchRunner):
        # Should not raise RuntimeError!
        res_ctx = await stage.execute(base_context)

    # All candidates in failing batch are marked failed, stage returns gracefully
    assert len(res_ctx.candidates) == 0
    assert c1.error is not None
    assert "Batch startup failure" in c1.error

