"""Unit tests for active real-time UX, GeoLookup skip_known smart caching, and identity resolution."""
from __future__ import annotations

import asyncio
from pathlib import Path
import sys
import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from src.core.config import AppConfig
from src.data.db import Database
from src.events.bus import EventBus
from src.events.models import BatchProgress, GeoProgress, RoundProgress, StageFinished, StageStarted
from src.cli.presenter import RichEventSubscriber
from src.parser.uri_parser import parse_uri
from src.pipeline.context import NodeCandidate, PipelineContext
from src.pipeline.stages.geo import GeoLookupStage
from src.pipeline.stages.speed import SpeedTournamentStage
from src.pipeline.stages.probe import BatchPingStage
from rich.console import Console


@pytest.fixture
def test_context(tmp_path: Path):
    db_file = tmp_path / "test.db"
    db = Database(str(db_file))
    event_bus = EventBus()
    config = AppConfig()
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
        workflow_name="test-workflow",
    )
    yield ctx
    db.close()


@pytest.mark.asyncio
async def test_geo_lookup_skip_known_avoids_xray(test_context: PipelineContext):
    """Verify that GeoLookupStage skips nodes whose country and ISP are already known."""
    uri1 = "trojan://pass1@1.1.1.1:443#Node1"
    uri2 = "vless://uuid2@2.2.2.2:443?type=tcp#Node2"

    p1 = parse_uri(uri1)
    p2 = parse_uri(uri2)
    assert p1 and p2

    c1 = NodeCandidate(node=p1, country_code="DE", isp="Hetzner Online GmbH")
    c2 = NodeCandidate(node=p2, country_code="XX", isp="Unknown")

    test_context.candidates = [c1, c2]

    # Pre-populate DB
    test_context.db.upsert_node(c1.to_node_record())
    test_context.db.upsert_node(c2.to_node_record())

    geo_stage = GeoLookupStage(
        skip_known=True,
        check_google=False,
        blocked_countries=[],
        batch_size=10,
    )

    # Mock _resolve_candidate for unknown nodes
    with patch.object(
        geo_stage,
        "_resolve_candidate",
        new=AsyncMock(return_value={
            "exit_ip": "2.2.2.2",
            "country_code": "US",
            "isp": "Cloudflare Inc.",
            "google_country": "US",
            "is_google_bad": False,
            "is_blocked": False,
        }),
    ):
        with patch("src.pipeline.stages.geo.XrayBatchRunner") as mock_runner:
            mock_runner.return_value.__aenter__.return_value = MagicMock()
            mock_runner.return_value.__aexit__.return_value = None

            events = []
            test_context.event_bus.subscribe(GeoProgress, lambda e: events.append(e))

            await geo_stage.execute(test_context)

            # c1 should be cached=True, c2 should be cached=False
            assert len(events) == 2
            cached_events = [e for e in events if e.cached]
            resolved_events = [e for e in events if not e.cached]

            assert len(cached_events) == 1
            assert cached_events[0].node_id == c1.node_id
            assert cached_events[0].country_code == "DE"
            assert cached_events[0].isp == "Hetzner Online GmbH"

            assert len(resolved_events) == 1
            assert resolved_events[0].node_id == c2.node_id
            assert resolved_events[0].country_code == "US"
            assert resolved_events[0].isp == "Cloudflare Inc."

            # Verify c2 identity is updated in candidate
            assert c2.country_code == "US"
            assert c2.isp == "Cloudflare Inc."


@pytest.mark.asyncio
async def test_speed_tournament_realtime_events(test_context: PipelineContext):
    """Verify that SpeedTournamentStage emits real-time RoundProgress per node."""
    uri1 = "trojan://pass1@1.1.1.1:443#Node1"
    uri2 = "vless://uuid2@2.2.2.2:443?type=tcp#Node2"

    p1 = parse_uri(uri1)
    p2 = parse_uri(uri2)
    assert p1 and p2

    c1 = NodeCandidate(node=p1)
    c2 = NodeCandidate(node=p2)
    test_context.candidates = [c1, c2]

    speed_stage = SpeedTournamentStage(
        batch_size=10,
        concurrency=2,
        speed_threshold_mbps=1.0,
        max_rounds=1,
    )

    # Mock _test_node_speed to return speeds
    async def mock_speed(sem, port):
        return 3.5 if port % 2 == 0 else 0.5

    with patch.object(speed_stage, "_test_node_speed", side_effect=mock_speed):
        with patch("src.pipeline.stages.speed.XrayBatchRunner") as mock_runner:
            mock_runner.return_value.__aenter__.return_value = MagicMock()
            mock_runner.return_value.__aexit__.return_value = None

            round_events = []
            test_context.event_bus.subscribe(RoundProgress, lambda e: round_events.append(e))

            await speed_stage.execute(test_context)

            assert len(round_events) >= 2
            assert round_events[0].completed == 1
            assert round_events[1].completed == 2
            assert round_events[0].total == 2


@pytest.mark.asyncio
async def test_rich_event_subscriber_active_ux():
    """Verify that RichEventSubscriber formats real-time events without crashing."""
    console = Console(record=True, width=120)
    subscriber = RichEventSubscriber(console=console)
    event_bus = EventBus()
    subscriber.attach(event_bus)

    # Trigger events
    event_bus.publish(StageStarted(stage_name="speed_tournament", total_items=10))
    event_bus.publish(RoundProgress(round_num=1, completed=1, total=10, node_id="abcd1234efgh", speed_mbps=4.25, passed=True))
    event_bus.publish(RoundProgress(round_num=1, completed=2, total=10, node_id="wxyz5678ijkl", speed_mbps=0.0, passed=False))
    event_bus.publish(BatchProgress(batch_index=1, total_batches=1, current_node=1, total_nodes=10, node_id="abcd1234efgh", success=True, latency_ms=120.5))
    event_bus.publish(GeoProgress(completed=1, total=10, node_id="abcd1234efgh", country_code="DE", isp="Hetzner", is_blocked=False, cached=True))
    event_bus.publish(StageFinished(stage_name="speed_tournament", passed_items=5, failed_items=5))

    output = console.export_text()
    assert "speed_tournament" in output
    assert "Round 1" in output
    assert "PASS" in output
    assert "4.25 Mbps" in output
    assert "FAIL" in output
    assert "120 ms" in output
    assert "OK" in output
    assert "(cached)" in output
    assert "DE" in output
    assert "🇩🇪" not in output
    assert "Hetzner" in output
