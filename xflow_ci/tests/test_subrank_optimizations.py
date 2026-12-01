"""Tests for subrank cross-source batching, fast SOCKS5 HTTP probing, and ingest capping."""
from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path
from unittest.mock import patch
import pytest

XRAYFLOW_ROOT = Path(__file__).resolve().parent.parent
if str(XRAYFLOW_ROOT) not in sys.path:
    sys.path.insert(0, str(XRAYFLOW_ROOT))

from src.core.config import AppConfig
from src.data.db import Database
from src.events.bus import EventBus
from src.events.models import SubrankProgress
from src.parser.uri_parser import parse_uri
from src.pipeline.context import NodeCandidate, PipelineContext
from src.pipeline.engine import PipelineEngine
from src.pipeline.stages.ingest import IngestStage
from src.pipeline.stages.source_scorer import SourceScorerStage, _socks5_http_ping


def test_subrank_yaml_tuned_parameters():
    """Verify workflows/subrank.yaml parses with tuned cross-source batching and ingest settings."""
    wf = PipelineEngine.load_workflow(XRAYFLOW_ROOT / "workflows" / "subrank.yaml")
    stages = wf.get_stages()
    assert [s.stage for s in stages] == ["ingest", "source_scorer", "export"]

    assert stages[0].params.get("max_per_source") == 250
    assert stages[0].params.get("timeout_sec") == 8.0

    scorer = stages[1].params
    assert scorer.get("sample_size") == 20
    assert scorer.get("sample_strategy") == "random"
    assert scorer.get("batch_size") == 150
    assert scorer.get("concurrency") == 80
    assert scorer.get("timeout_sec") == 2.5


@pytest.mark.asyncio
async def test_source_scorer_global_batching_and_dedup(tmp_path: Path):
    """Verify global batching probes shared node_ids once while scoring all sources independently."""
    cfg = AppConfig()
    cfg.paths.database_path = tmp_path / "test.db"
    db = Database(cfg.paths.database_path)
    bus = EventBus()
    ctx = PipelineContext(config=cfg, db=db, event_bus=bus, xray_binary=Path("xray"))

    try:
        # Shared node appears in both sub1 and sub2; unique nodes appear in one each
        shared_uri = "vless://u1@1.1.1.1:443?type=tcp&security=tls#Shared"
        sub1_only = "vless://u2@1.1.1.2:443?type=tcp&security=tls#Sub1Only"
        sub2_only = "vless://u3@2.2.2.2:443?type=tcp&security=tls#Sub2Only"

        ctx.candidates = [
            NodeCandidate(node=parse_uri(shared_uri), source_url="https://sub1.test/list"),
            NodeCandidate(node=parse_uri(sub1_only), source_url="https://sub1.test/list"),
            NodeCandidate(node=parse_uri(shared_uri), source_url="https://sub2.test/list"),
            NodeCandidate(node=parse_uri(sub2_only), source_url="https://sub2.test/list"),
        ]

        events: list[SubrankProgress] = []
        bus.subscribe(SubrankProgress, lambda e: events.append(e))

        probed_batches: list[list[str]] = []
        alive_nid = parse_uri(shared_uri).node_id

        async def fake_probe_batch(c_ctx, nodes):
            probed_batches.append([n.node_id for n in nodes])
            return {n.node_id for n in nodes if n.node_id == alive_nid}

        stage = SourceScorerStage(sample_size=10, batch_size=150, concurrency=100, record_subrank=True)
        with patch.object(stage, "_probe_batch_nodes", side_effect=fake_probe_batch):
            res = await stage.execute(ctx)

        # All 3 unique nodes across both subscriptions probed in a single batch
        assert len(probed_batches) == 1
        assert len(probed_batches[0]) == 3

        assert len(events) == 2
        assert res.source_scores["https://sub1.test/list"] == res.source_scores["https://sub2.test/list"]
        assert res.source_scores["https://sub1.test/list"] > 0.0
    finally:
        db.close()


@pytest.mark.asyncio
async def test_socks5_http_ping_against_local_mock():
    """Verify _socks5_http_ping succeeds on HTTP 204 and fails on HTTP 500 over local SOCKS5."""

    async def handle_socks5(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            greeting = await reader.readexactly(3)
            assert greeting == b"\x05\x01\x00"
            writer.write(b"\x05\x00")
            await writer.drain()

            hdr = await reader.readexactly(4)
            assert hdr[:3] == b"\x05\x01\x00"
            assert hdr[3] == 3
            dlen = (await reader.readexactly(1))[0]
            _ = await reader.readexactly(dlen + 2)
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()

            req = await reader.readuntil(b"\r\n\r\n")
            if b"/ok" in req:
                writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            else:
                writer.write(b"HTTP/1.1 500 Server Error\r\nConnection: close\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(handle_socks5, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        assert await _socks5_http_ping(port, "http://cp.cloudflare.com/ok") is True
        assert await _socks5_http_ping(port, "http://cp.cloudflare.com/fail") is False


@pytest.mark.asyncio
async def test_source_scorer_enforces_hard_timeout():
    """Verify SourceScorerStage._test_node_ping cuts off hung SOCKS5 handshakes."""

    async def stall_socks5(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        await asyncio.sleep(5.0)
        writer.close()

    server = await asyncio.start_server(stall_socks5, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    stage = SourceScorerStage(timeout_sec=0.2, concurrency=4)
    sem = asyncio.Semaphore(4)

    async with server:
        t0 = time.perf_counter()
        ok = await stage._test_node_ping(sem, port, "http://cp.cloudflare.com/generate_204")
        elapsed = time.perf_counter() - t0

    assert ok is False
    assert elapsed < 1.0


def test_ingest_stage_caps_uris_per_source():
    """Verify IngestStage._cap_source_uris limits URI count before parse_uri runs."""
    stage = IngestStage(max_per_source=10)
    uris = [f"vless://u{i}@1.1.1.1:443#N{i}" for i in range(100)]
    capped = stage._cap_source_uris(uris)
    assert len(capped) == 10
    assert len(set(capped)) == 10
