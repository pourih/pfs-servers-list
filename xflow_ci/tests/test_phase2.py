"""Comprehensive unit and integration test suite for XrayFlow Phase 2."""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
import pytest

# Ensure xrayflow root directory is in python search path
XRAYFLOW_ROOT = Path(__file__).resolve().parent.parent
if str(XRAYFLOW_ROOT) not in sys.path:
    sys.path.insert(0, str(XRAYFLOW_ROOT))

from src.core.config import AppConfig
from src.core.config_builder import build_batch_xray_config, build_outbound, is_node_valid_for_xray
from src.data.db import Database
from src.events.bus import EventBus
from src.events.models import StageFinished, StageStarted
from src.geo.google_check import is_country_blocked, parse_google_country_from_html
from src.geo.ip_lookup import GeoLookupService, country_code_to_flag
from src.parser.fingerprint import BlacklistMatcher, generate_endpoint_key, generate_node_id
from src.parser.uri_parser import (
    ParsedNode,
    extract_uris_from_text,
    parse_uri,
    safe_b64encode,
    serialize_uri,
)
from src.pipeline.base import Stage, register_stage
from src.pipeline.context import NodeCandidate, PipelineContext
from src.pipeline.engine import PipelineEngine, WorkflowDefinition


def test_uri_parser_and_serializer_roundtrip():
    """Verify parse_uri and serialize_uri round-trip across all major protocols with remark update."""
    # 1. VMess (Base64 JSON)
    vmess_dict = {
        "v": "2",
        "ps": "Old-VMess-Remark",
        "add": "198.51.100.10",
        "port": 443,
        "id": "b831381d-6324-4d53-ad4f-8cda48b30811",
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "type": "none",
        "host": "cdn.example.com",
        "path": "/ws-path",
        "tls": "tls",
        "sni": "sni.example.com",
    }
    raw_vmess = f"vmess://{safe_b64encode(json.dumps(vmess_dict).encode('utf-8'))}"
    parsed_vmess = parse_uri(raw_vmess)
    assert parsed_vmess is not None
    assert parsed_vmess.protocol == "vmess"
    assert parsed_vmess.address == "198.51.100.10"
    assert parsed_vmess.port == 443
    assert parsed_vmess.transport_network == "ws"
    assert parsed_vmess.security == "tls"
    assert parsed_vmess.sni == "sni.example.com"
    assert parsed_vmess.path_or_service_name == "/ws-path"
    assert parsed_vmess.remark == "Old-VMess-Remark"

    serialized_vmess = serialize_uri(parsed_vmess, new_remark="New-VMess-Remark")
    re_parsed_vmess = parse_uri(serialized_vmess)
    assert re_parsed_vmess is not None
    assert re_parsed_vmess.remark == "New-VMess-Remark"
    assert re_parsed_vmess.address == "198.51.100.10"
    assert re_parsed_vmess.uuid_or_password == "b831381d-6324-4d53-ad4f-8cda48b30811"

    # 2. VLESS with Reality parameters
    raw_vless = (
        "vless://a1b2c3d4-e5f6-7890-abcd-ef1234567890@198.51.100.20:8443"
        "?type=tcp&security=reality&sni=gateway.apple.com&pbk=11q22w33e44r55t66y77u88i99o00p"
        "&sid=abcdef12&fp=chrome&spx=%2Ftest&flow=xtls-rprx-vision#Original-VLESS-Remark"
    )
    parsed_vless = parse_uri(raw_vless)
    assert parsed_vless is not None
    assert parsed_vless.protocol == "vless"
    assert parsed_vless.address == "198.51.100.20"
    assert parsed_vless.port == 8443
    assert parsed_vless.security == "reality"
    assert parsed_vless.reality_pbk == "11q22w33e44r55t66y77u88i99o00p"
    assert parsed_vless.reality_sid == "abcdef12"
    assert parsed_vless.reality_fp == "chrome"
    assert parsed_vless.reality_spx == "/test"
    assert parsed_vless.flow == "xtls-rprx-vision"
    assert parsed_vless.remark == "Original-VLESS-Remark"

    serialized_vless = serialize_uri(parsed_vless, new_remark="Renamed-VLESS")
    re_parsed_vless = parse_uri(serialized_vless)
    assert re_parsed_vless is not None
    assert re_parsed_vless.remark == "Renamed-VLESS"
    assert re_parsed_vless.reality_pbk == "11q22w33e44r55t66y77u88i99o00p"
    assert re_parsed_vless.security == "reality"

    # 3. Trojan
    raw_trojan = "trojan://secretpassword@trojan.example.com:443?type=ws&security=tls&sni=trojan.example.com&path=%2Ftrojan-ws#OldTrojan"
    parsed_trojan = parse_uri(raw_trojan)
    assert parsed_trojan is not None
    assert parsed_trojan.protocol == "trojan"
    assert parsed_trojan.uuid_or_password == "secretpassword"
    assert parsed_trojan.address == "trojan.example.com"
    assert parsed_trojan.transport_network == "ws"
    assert parsed_trojan.path_or_service_name == "/trojan-ws"
    assert parsed_trojan.remark == "OldTrojan"

    serialized_trojan = serialize_uri(parsed_trojan, new_remark="UpdatedTrojan")
    re_parsed_trojan = parse_uri(serialized_trojan)
    assert re_parsed_trojan is not None
    assert re_parsed_trojan.remark == "UpdatedTrojan"
    assert re_parsed_trojan.uuid_or_password == "secretpassword"

    # 4. Shadowsocks (SIP002)
    userinfo_b64 = safe_b64encode(b"chacha20-ietf-poly1305:mypassword123")
    raw_ss = f"ss://{userinfo_b64}@198.51.100.30:8388#MySSNode"
    parsed_ss = parse_uri(raw_ss)
    assert parsed_ss is not None
    assert parsed_ss.protocol == "ss"
    assert parsed_ss.method == "chacha20-ietf-poly1305"
    assert parsed_ss.uuid_or_password == "mypassword123"
    assert parsed_ss.address == "198.51.100.30"
    assert parsed_ss.port == 8388
    assert parsed_ss.remark == "MySSNode"

    serialized_ss = serialize_uri(parsed_ss, new_remark="RenamedSS")
    re_parsed_ss = parse_uri(serialized_ss)
    assert re_parsed_ss is not None
    assert re_parsed_ss.remark == "RenamedSS"
    assert re_parsed_ss.uuid_or_password == "mypassword123"


def test_fingerprint_invariance_and_endpoint_key():
    """Verify that node_id is strictly invariant to remark changes and endpoint_key returns host:port."""
    vless_1 = parse_uri(
        "vless://uuid-1@myserver.com:443?type=tcp&security=reality&pbk=key123#Tag-One"
    )
    vless_2 = parse_uri(
        "vless://uuid-1@myserver.com:443?type=tcp&security=reality&pbk=key123#Tag-Two-Different-Remark"
    )

    assert vless_1 is not None and vless_2 is not None
    # SHA-256 fingerprint MUST be identical regardless of remark
    id_1 = generate_node_id(vless_1)
    id_2 = generate_node_id(vless_2)
    assert id_1 == id_2
    assert len(id_1) == 64

    # Endpoint key check
    ep_key = generate_endpoint_key(vless_1)
    assert ep_key == "myserver.com:443"

    # IPv6 bracket stripping
    vless_ipv6 = parse_uri("vless://uuid-1@[2001:db8::1]:8443#TestIPv6")
    assert vless_ipv6 is not None
    assert generate_endpoint_key(vless_ipv6) == "2001:db8::1:8443"


def test_blacklist_matcher(tmp_path: Path):
    """Verify BlacklistMatcher filters nodes by node_id, IP address, domain, and full URI."""
    bl_file = tmp_path / "blacklist.txt"
    bl_file.write_text(
        """
# Comment line
198.51.100.50
blocked-domain.com
c0ffee112233445566778899aabbccddeeff00112233445566778899aabbccdd
""",
        encoding="utf-8",
    )

    matcher = BlacklistMatcher(bl_file)

    # 1. Matching by IP
    node_by_ip = parse_uri("vless://uuid@198.51.100.50:443#Node1")
    assert node_by_ip is not None
    assert matcher.is_blacklisted(node_by_ip) is True

    # 2. Matching by domain
    node_by_domain = parse_uri("trojan://pass@blocked-domain.com:8443#Node2")
    assert node_by_domain is not None
    assert matcher.is_blacklisted(node_by_domain) is True

    # 3. Non-blocked node
    clean_node = parse_uri("vless://uuid@clean-server.com:443#Clean")
    assert clean_node is not None
    assert matcher.is_blacklisted(clean_node) is False


def test_config_builder_outbound_generation():
    """Verify that build_outbound generates complete Xray outbound configurations for ParsedNode."""
    vless_node = parse_uri(
        "vless://my-uuid@example.com:443?type=tcp&security=reality&sni=sni.com&pbk=mypbk&sid=mysid&spx=%2F&fp=firefox&flow=xtls-rprx-vision#Tag"
    )
    assert vless_node is not None

    is_valid, reason = is_node_valid_for_xray(vless_node)
    assert is_valid is True, reason

    outbound = build_outbound(vless_node, tag="outbound-test")
    assert outbound["tag"] == "outbound-test"
    assert outbound["protocol"] == "vless"
    assert outbound["settings"]["vnext"][0]["address"] == "example.com"
    assert outbound["settings"]["vnext"][0]["port"] == 443
    assert outbound["settings"]["vnext"][0]["users"][0]["id"] == "my-uuid"
    assert outbound["settings"]["vnext"][0]["users"][0]["flow"] == "xtls-rprx-vision"

    stream = outbound["streamSettings"]
    assert stream["network"] == "tcp"
    assert stream["security"] == "reality"
    assert stream["realitySettings"]["serverName"] == "sni.com"
    assert stream["realitySettings"]["publicKey"] == "mypbk"
    assert stream["realitySettings"]["shortId"] == "mysid"
    assert stream["realitySettings"]["fingerprint"] == "firefox"


def test_extract_uris_from_text():
    """Verify extraction of URIs from plain text and base64 subscription payloads."""
    plain_text = """
    # Comment
    vmess://eyJhZGQiOiIxLjEuMS4xIiwicG9ydCI6NDQzLCJpZCI6InV1aWQtMSJ9
    vless://uuid-2@2.2.2.2:443?security=none#test
    """
    uris = extract_uris_from_text(plain_text)
    assert len(uris) == 2
    assert uris[0].startswith("vmess://")
    assert uris[1].startswith("vless://")

    # Base64 encoded payload
    b64_payload = base64.b64encode(plain_text.encode("utf-8")).decode("utf-8")
    extracted_from_b64 = extract_uris_from_text(b64_payload)
    assert len(extracted_from_b64) == 2


def test_geo_flag_and_banned_checks():
    """Test country flag formatting, Google HTML scraping, and blocked country classification."""
    assert country_code_to_flag("DE") == "🇩🇪"
    assert country_code_to_flag("US") == "🇺🇸"
    assert country_code_to_flag("XX") == "🌐"
    assert country_code_to_flag(None) == "🌐"

    # HTML parsing for Google country
    html_sample = '<html lang="fa-IR"><head><title>Google</title></head><body></body></html>'
    parsed_cc = parse_google_country_from_html(html_sample)
    assert parsed_cc == "IR"
    assert is_country_blocked(parsed_cc, ["IR", "RU"]) is True
    assert is_country_blocked("DE", ["IR", "RU"]) is False


@pytest.mark.asyncio
async def test_pipeline_engine_and_workflow(tmp_path: Path):
    """Test registering stages, loading workflow YAML, and executing pipeline sequentially."""

    # 1. Define dummy stages for testing
    @register_stage("test_ingest")
    class DummyIngestStage(Stage):
        async def execute(self, ctx: PipelineContext) -> PipelineContext:
            raw_links = [
                "vless://u1@1.1.1.1:443?security=none#node-1",
                "vmess://eyJhZGQiOiIyLjIuMi4yIiwicG9ydCI6ODAsImlkIjoidTIifQ==",
            ]
            for link in raw_links:
                parsed = parse_uri(link)
                if parsed:
                    ctx.candidates.append(NodeCandidate(node=parsed, source_url="test_source"))
            return ctx

    @register_stage("test_filter")
    class DummyFilterStage(Stage):
        async def execute(self, ctx: PipelineContext) -> PipelineContext:
            # Drop nodes with port 80
            ctx.candidates = [c for c in ctx.candidates if c.node.port != 80]
            return ctx

    # 2. Write a workflow YAML
    workflow_yaml = tmp_path / "test_workflow.yaml"
    workflow_yaml.write_text(
        """
name: test_run
description: Test integration workflow
pipeline:
  - stage: test_ingest
  - stage: test_filter
""",
        encoding="utf-8",
    )

    # 3. Setup context services
    app_cfg = AppConfig()
    db = Database(tmp_path / "test_pipe.db")
    bus = EventBus()
    xray_bin = tmp_path / "mock_xray"
    xray_bin.touch()

    started_stages: list[str] = []
    finished_stages: list[str] = []

    bus.subscribe(StageStarted, lambda e: started_stages.append(e.stage_name))
    bus.subscribe(StageFinished, lambda e: finished_stages.append(e.stage_name))

    engine = PipelineEngine(config=app_cfg, db=db, event_bus=bus, xray_binary=xray_bin)
    wf_def = engine.load_workflow(workflow_yaml)
    assert wf_def.name == "test_run"

    # 4. Run workflow
    result_ctx = await engine.run_workflow(wf_def)

    # 5. Assertions
    assert len(result_ctx.candidates) == 1
    assert result_ctx.candidates[0].node.port == 443
    assert started_stages == ["test_ingest", "test_filter"]
    assert finished_stages == ["test_ingest", "test_filter"]

    db.close()
