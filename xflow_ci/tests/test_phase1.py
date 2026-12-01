"""Phase 1 unit and integration tests for XrayFlow."""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
import pytest

# Ensure xrayflow directory is on Python path
XRAYFLOW_ROOT = Path(__file__).resolve().parent.parent
if str(XRAYFLOW_ROOT) not in sys.path:
    sys.path.insert(0, str(XRAYFLOW_ROOT))

from src.core.binary_manager import BinaryManager
from src.core.config import AppConfig, load_config
from src.core.config_builder import build_batch_xray_config, build_outbound
from src.core.runner import XrayBatchRunner
from src.data.db import Database
from src.data.models import NodeRecord
from src.events.bus import EventBus
from src.events.models import BatchProgress, NodeTested, StageFinished, StageStarted


def test_app_config_defaults(tmp_path: Path):
    """Test that AppConfig loads defaults and ensures directories exist."""
    yaml_file = tmp_path / "custom_config.yaml"
    yaml_file.write_text(
        """
general:
  node_prefix: "testflow"
  log_level: "DEBUG"
paths:
  bin_dir: "{tmp}/bin"
  database_path: "{tmp}/data/test.db"
  results_dir: "{tmp}/results"
xray:
  startup_timeout_sec: 7.5
  base_socks_port: 20000
""".replace("{tmp}", tmp_path.as_posix()),
        encoding="utf-8",
    )

    cfg = load_config(yaml_file)
    assert cfg.general.node_prefix == "testflow"
    assert cfg.general.log_level == "DEBUG"
    assert cfg.xray.startup_timeout_sec == 7.5
    assert cfg.xray.base_socks_port == 20000
    assert cfg.paths.bin_dir.is_dir()
    assert cfg.paths.results_dir.is_dir()
    assert cfg.paths.database_path.parent.is_dir()


def test_database_operations(tmp_path: Path):
    """Test SQLite Database table creation, upsert, strikes, metrics, and stats."""
    db_file = tmp_path / "test_nodes.db"
    db = Database(db_file)

    # 1. Test upsert node
    node1 = NodeRecord(
        node_id="sha256_node_1",
        raw_uri="vless://user@1.1.1.1:443?security=tls",
        protocol="vless",
        server_address="1.1.1.1",
        port=443,
    )
    seq1 = db.upsert_node(node1)
    assert seq1 == 1

    node2 = NodeRecord(
        node_id="sha256_node_2",
        raw_uri="vmess://eyJhZGQiOiIyLjIuMi4yIn0=",
        protocol="vmess",
        server_address="2.2.2.2",
        port=80,
    )
    seq2 = db.upsert_node(node2)
    assert seq2 == 2

    # Verify retrieval
    rec1 = db.get_node("sha256_node_1")
    assert rec1 is not None
    assert rec1.seq_id == 1
    assert rec1.protocol == "vless"
    assert rec1.is_dead == 0

    # 2. Test active nodes list
    active = db.get_active_nodes()
    assert len(active) == 2

    # 3. Test metric updates
    db.update_test_metrics("sha256_node_1", latency_ms=123.4, speed_mbps=15.6)
    rec1_updated = db.get_node("sha256_node_1")
    assert rec1_updated.http_latency_ms == 123.4
    assert rec1_updated.last_speed_mbps == 15.6

    # 4. Test score increments
    db.increment_node_score("sha256_node_1", points=3, reason="round_1")
    rec1_scored = db.get_node("sha256_node_1")
    assert rec1_scored.cumulative_score == 3

    # 5. Test strike tracking and killing
    assert db.record_strike("sha256_node_2", max_strikes=3) is False
    assert db.record_strike("sha256_node_2", max_strikes=3) is False
    # Third strike kills the node
    assert db.record_strike("sha256_node_2", max_strikes=3) is True

    rec2 = db.get_node("sha256_node_2")
    assert rec2.is_dead == 1
    assert rec2.consecutive_zero_runs == 3

    # Now active nodes should only be 1
    active_now = db.get_active_nodes()
    assert len(active_now) == 1
    assert active_now[0].node_id == "sha256_node_1"

    # Reset strikes
    db.reset_strikes("sha256_node_2")
    rec2_reset = db.get_node("sha256_node_2")
    assert rec2_reset.consecutive_zero_runs == 0

    # 6. Test Geo caching
    db.set_cached_geo("1.1.1.1", {"country_code": "US", "isp": "Cloudflare", "google_country": "US", "is_google_bad": False})
    geo = db.get_cached_geo("1.1.1.1", ttl_days=7)
    assert geo is not None
    assert geo["country_code"] == "US"
    assert geo["isp"] == "Cloudflare"

    # 7. Test Subrank probe and stats
    db.record_subrank_probe("https://example.com/sub", "ISP_A", tested=20, alive=18, wilson_score=0.85)
    leaderboard = db.get_subrank_leaderboard()
    assert len(leaderboard) == 1
    assert leaderboard[0]["source_url"] == "https://example.com/sub"

    stats = db.get_stats()
    assert stats["total_nodes"] == 2
    assert stats["active_nodes"] == 1
    assert stats["dead_nodes"] == 1
    assert stats["total_runs"] == 1  # 1 score entry
    assert stats["avg_latency"] == 123.4

    db.close()


def test_config_builder_batch_mapping():
    """Test build_batch_xray_config output structure and routing bindings."""
    nodes = [
        NodeRecord(
            node_id="node_a",
            raw_uri="vless://...",
            protocol="vless",
            server_address="example.com",
            port=443,
        ),
        NodeRecord(
            node_id="node_b",
            raw_uri="trojan://...",
            protocol="trojan",
            server_address="198.51.100.1",
            port=8443,
        ),
    ]

    base_port = 10800
    config_dict, port_map = build_batch_xray_config(nodes, base_socks_port=base_port)

    # 1. Port mapping checks
    assert port_map["node_a"] == 10800
    assert port_map["node_b"] == 10801

    # 2. Inbound checks
    inbounds = config_dict["inbounds"]
    assert len(inbounds) == 2
    assert inbounds[0]["tag"] == "inbound-node_a"
    assert inbounds[0]["port"] == 10800
    assert inbounds[0]["protocol"] == "socks"
    assert inbounds[1]["tag"] == "inbound-node_b"
    assert inbounds[1]["port"] == 10801

    # 3. Outbound checks
    outbounds = config_dict["outbounds"]
    # 2 node outbounds + 1 direct fallback
    assert len(outbounds) == 3
    tags = [o["tag"] for o in outbounds]
    assert "outbound-node_a" in tags
    assert "outbound-node_b" in tags
    assert "direct" in tags

    # 4. Routing rule 1-to-1 strict binding
    rules = config_dict["routing"]["rules"]
    assert len(rules) == 2
    assert rules[0]["inboundTag"] == ["inbound-node_a"]
    assert rules[0]["outboundTag"] == "outbound-node_a"
    assert rules[1]["inboundTag"] == ["inbound-node_b"]
    assert rules[1]["outboundTag"] == "outbound-node_b"


@pytest.mark.asyncio
async def test_event_bus():
    """Test EventBus synchronous and asynchronous handler dispatching."""
    bus = EventBus()
    received_sync: list[NodeTested] = []
    received_async: list[BatchProgress] = []

    def on_node_tested(event: NodeTested):
        received_sync.append(event)

    async def on_batch_progress(event: BatchProgress):
        received_async.append(event)

    bus.subscribe(NodeTested, on_node_tested)
    bus.subscribe(BatchProgress, on_batch_progress)

    # Publish NodeTested
    evt_tested = NodeTested(node_id="test_node", success=True, latency_ms=45.2)
    bus.publish(evt_tested)
    assert len(received_sync) == 1
    assert received_sync[0].node_id == "test_node"
    assert received_sync[0].latency_ms == 45.2

    # Publish BatchProgress
    evt_batch = BatchProgress(batch_index=1, total_batches=3, current_node=1, total_nodes=10, node_id="test_node", success=True)
    await bus.publish_async(evt_batch)
    assert len(received_async) == 1
    assert received_async[0].batch_index == 1


def test_binary_manager_properties(tmp_path: Path):
    """Test BinaryManager OS/arch naming and executable checks."""
    mgr = BinaryManager(bin_dir=tmp_path)
    asset_name = mgr.get_asset_name()
    assert "Xray-" in asset_name
    assert asset_name.endswith(".zip")
    assert mgr.binary_name in ("xray", "xray.exe")


@pytest.mark.asyncio
async def test_xray_batch_runner_zero_disk():
    """Test XrayBatchRunner zero-disk stdin configuration injection with live binary if present."""
    bin_path = XRAYFLOW_ROOT / "bin" / ("xray.exe" if sys.platform == "win32" else "xray")
    if not bin_path.is_file():
        pytest.skip("Local xray executable not found in bin/")

    nodes = [{"node_id": "test_n1", "protocol": "freedom"}]
    cfg, port_map = build_batch_xray_config(nodes, base_socks_port=18960)

    async with XrayBatchRunner(bin_path, cfg, port_map, startup_timeout_sec=5.0) as runner:
        proxy_url = runner.get_proxy_url("test_n1")
        assert proxy_url == "socks5://127.0.0.1:18960"
        # Verify socket connection succeeds
        reader, writer = await asyncio.open_connection("127.0.0.1", 18960)
        writer.close()
        await writer.wait_closed()
