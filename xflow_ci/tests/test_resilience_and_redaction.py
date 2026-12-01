"""Tests for Linux BinaryManager auth/retry, env subscription injection, HTTP 429 resilience, and redaction."""
from __future__ import annotations

import base64
import io
import json
import os
from pathlib import Path
import stat
import sys
from unittest.mock import AsyncMock, MagicMock, patch
import zipfile
import httpx
import pytest

XFLOW_CI_ROOT = Path(__file__).resolve().parent.parent
if str(XFLOW_CI_ROOT) not in sys.path:
    sys.path.insert(0, str(XFLOW_CI_ROOT))

from src.cli.redaction import redact_proxy_uri, redact_text, redact_url
from src.core.binary_manager import BinaryManager
from src.core.config import AppConfig
from src.data.db import Database
from src.events.bus import EventBus
from src.events.models import GeoProgress, GreyNoiseProgress, StageDiagnostic
from src.geo.google_check import detect_google_country_detailed
from src.geo.ip_lookup import GeoLookupService
from src.parser.uri_parser import parse_uri
from src.pipeline.context import NodeCandidate, PipelineContext
from src.pipeline.stages.geo import GeoLookupStage
from src.pipeline.stages.greynoise import GreyNoiseStage
from src.pipeline.stages.ingest import IngestStage


def test_binary_manager_linux_naming_chmod_and_release_api_fallback(tmp_path: Path, monkeypatch):
    """Verify Linux-only binary naming, +x recovery, and GitHub API token fallback on download."""
    mgr = BinaryManager(bin_dir=tmp_path)
    assert mgr.binary_name == "xray"
    assert "Xray-linux-" in mgr.get_asset_name()

    # Existing file lacking +x should be fixed cleanly
    local_bin = tmp_path / "xray"
    local_bin.write_bytes(b"#!/bin/sh\nexit 0\n")
    local_bin.chmod(0o644)
    resolved = mgr.get_binary_path()
    assert resolved == local_bin.resolve()
    assert os.access(local_bin, os.X_OK)
    local_bin.unlink()

    # Test API fallback with token auth header
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("xray", b"fake-elf-binary")
    zip_bytes = zip_buf.getvalue()

    seen_headers: list[dict[str, str]] = []

    class FakeClient:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def get(self, url, headers=None):
            seen_headers.append(dict(headers or {}))
            req = httpx.Request("GET", url)
            if "releases/latest/download/" in url:
                return httpx.Response(502, request=req)
            if "api.github.com/repos/XTLS/Xray-core/releases/latest" in url:
                return httpx.Response(
                    200,
                    json={"assets": [{"name": mgr.get_asset_name(), "browser_download_url": "https://dl.example.test/xray.zip"}]},
                    request=req,
                )
            return httpx.Response(200, content=zip_bytes, request=req)

    monkeypatch.setenv("XFLOW_GH_RELEASE_TOKEN", "ghp_test_token_123456")
    with patch("src.core.binary_manager.httpx.Client", FakeClient):
        installed = mgr.download_binary()

    assert installed.is_file()
    assert os.access(installed, os.X_OK)
    assert any(h.get("Authorization") == "Bearer ghp_test_token_123456" for h in seen_headers)


@pytest.mark.asyncio
async def test_ingest_injects_extra_subscriptions_and_retries_429(tmp_path: Path, monkeypatch):
    """Verify XFLOW_EXTRA_SUBSCRIPTIONS env parsing, dedup, comment skip, and 429 retry."""
    cfg = AppConfig()
    cfg.paths.database_path = tmp_path / "test.db"
    cfg.paths.subscriptions_file = tmp_path / "subs.txt"
    cfg.paths.subscriptions_file.write_text("https://public.example.org/sub.txt\n", encoding="utf-8")

    monkeypatch.setenv(
        "XFLOW_EXTRA_SUBSCRIPTIONS",
        "# comment line\n\n  https://private.example.org/feed?token=secret_sub_999  \nhttps://public.example.org/sub.txt\r\n",
    )

    sample_vless = "vless://44444444-4444-4444-4444-444444444444@198.51.100.40:443?type=tcp&security=none#node"
    attempts: dict[str, int] = {}

    class FakeAsyncClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, url, timeout=None):
            attempts[url] = attempts.get(url, 0) + 1
            req = httpx.Request("GET", url)
            if "private.example.org" in url and attempts[url] == 1:
                return httpx.Response(429, headers={"Retry-After": "0"}, request=req)
            return httpx.Response(200, text=sample_vless, request=req)

    db = Database(cfg.paths.database_path)
    bus = EventBus()
    ctx = PipelineContext(config=cfg, db=db, event_bus=bus, xray_binary=Path("xray"))

    try:
        stage = IngestStage(from_sources=["subscriptions"], sync_to_db=False, timeout_sec=2.0)
        with patch("src.pipeline.stages.ingest.httpx.AsyncClient", FakeAsyncClient), patch(
            "src.pipeline.stages.ingest.asyncio.sleep", new=AsyncMock()
        ):
            await stage.execute(ctx)

        assert attempts["https://public.example.org/sub.txt"] == 1
        assert attempts["https://private.example.org/feed?token=secret_sub_999"] == 2
        assert len(ctx.candidates) == 2
    finally:
        db.close()


@pytest.mark.asyncio
async def test_google_429_detection_and_geo_retention(tmp_path: Path):
    """HTTP 429 from Google retains node without poisoning geo_cache or blacklisting."""
    class FakeResp:
        def __init__(self, status_code: int, text: str = "", url: str = "https://www.google.com/ncr", headers=None):
            self.status_code = status_code
            self.text = text
            self.url = url
            self.headers = headers or {}

    class FakeGeoAsyncClient:
        def __init__(self, **kwargs):
            self.calls = 0

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, url, follow_redirects=True, headers=None, timeout=None):
            self.calls += 1
            if "geojs" in url:
                class GeoResp:
                    status_code = 200

                    def json(self):
                        return {"ip": "203.0.113.50", "country_code": "DE", "organization_name": "Hetzner"}

                return GeoResp()
            return FakeResp(429, text="Too Many Requests", url="https://www.google.com/sorry/index")

    client_inst = FakeGeoAsyncClient()
    detected, is_bad, err, rl = await detect_google_country_detailed(client_inst, timeout_sec=1.0)
    assert detected is None and is_bad is False and rl is True

    cfg = AppConfig()
    cfg.paths.database_path = tmp_path / "geo.db"
    cfg.paths.blacklist_file = tmp_path / "blacklist.txt"
    cfg.paths.blacklist_file.write_text("", encoding="utf-8")
    db = Database(cfg.paths.database_path)
    try:
        service = GeoLookupService(db)
        with patch("src.geo.ip_lookup.httpx.AsyncClient", FakeGeoAsyncClient):
            res = await service.resolve_node_geo("socks5://127.0.0.1:20800", check_google=True, timeout_sec=1.0)
        assert res["rate_limited"] is True
        assert res["country_code"] == "DE"
        assert db.get_cached_geo("203.0.113.50") is None

        # Now verify GeoLookupStage retains the 429-limited node cleanly and emits warning diagnostic
        bus = EventBus()
        diags: list[StageDiagnostic] = []
        bus.subscribe(StageDiagnostic, lambda e: diags.append(e))

        node = parse_uri("vless://55555555-5555-5555-5555-555555555555@203.0.113.50:443?type=tcp#n")
        assert node is not None
        cand = NodeCandidate(node=node)
        ctx = PipelineContext(config=cfg, db=db, event_bus=bus, xray_binary=Path("xray"), candidates=[cand])

        class MockRunner:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            def get_proxy_url(self, nid):
                return "socks5://127.0.0.1:20800"

        stage = GeoLookupStage(
            skip_known=False,
            two_pass=False,
            require_google_match=True,
            drop_unresolved_google=True,
            auto_blacklist=True,
        )

        with patch("src.pipeline.stages.geo.XrayBatchRunner", MockRunner), patch.object(
            GeoLookupService,
            "resolve_node_geo",
            new=AsyncMock(
                return_value={
                    "exit_ip": "203.0.113.50",
                    "country_code": "DE",
                    "isp": "Hetzner",
                    "google_country": None,
                    "is_google_bad": False,
                    "is_blocked": False,
                    "error": "Google HTTP 429 rate limited",
                    "rate_limited": True,
                }
            ),
        ):
            res_ctx = await stage.execute(ctx)

        assert len(res_ctx.candidates) == 1
        assert res_ctx.metadata["geo_rate_limited"] == 1
        assert db.get_cached_geo("203.0.113.50") is None
        assert cfg.paths.blacklist_file.read_text(encoding="utf-8") == ""
        assert any(d.severity == "warning" and "429" in d.title for d in diags)
    finally:
        db.close()


@pytest.mark.asyncio
async def test_greynoise_api_key_and_429_retention(tmp_path: Path, monkeypatch):
    """GreyNoise HTTP 429 emits warning, skips auto-blacklist, and retains candidate under drop_unverified."""
    monkeypatch.setenv("GREYNOISE_API_KEY", "gn_secret_api_key_777")
    captured_headers: list[dict[str, str]] = []

    class FakeClient:
        def __init__(self, **kwargs):
            captured_headers.append(dict(kwargs.get("headers") or {}))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, url):
            req = httpx.Request("GET", url)
            return httpx.Response(429, headers={"Retry-After": "2"}, request=req)

    cfg = AppConfig()
    cfg.paths.database_path = tmp_path / "gn.db"
    cfg.paths.blacklist_file = tmp_path / "blacklist.txt"
    cfg.paths.blacklist_file.write_text("", encoding="utf-8")
    db = Database(cfg.paths.database_path)
    bus = EventBus()
    diags: list[StageDiagnostic] = []
    gn_events: list[GreyNoiseProgress] = []
    bus.subscribe(StageDiagnostic, lambda e: diags.append(e))
    bus.subscribe(GreyNoiseProgress, lambda e: gn_events.append(e))

    try:
        node = parse_uri("vless://66666666-6666-6666-6666-666666666666@198.51.100.60:443?type=tcp#gn")
        assert node is not None
        ctx = PipelineContext(
            config=cfg,
            db=db,
            event_bus=bus,
            xray_binary=Path("xray"),
            candidates=[NodeCandidate(node=node)],
        )

        class MockRunner:
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return None

            def get_proxy_url(self, nid):
                return "socks5://127.0.0.1:20800"

        stage = GreyNoiseStage(skip_known=False, two_pass=False, drop_unverified=True, auto_blacklist=True)
        with patch("src.pipeline.stages.greynoise.XrayBatchRunner", MockRunner), patch(
            "src.pipeline.stages.greynoise.httpx.AsyncClient", FakeClient
        ), patch("src.pipeline.stages.greynoise.asyncio.sleep", new=AsyncMock()):
            res_ctx = await stage.execute(ctx)

        assert any(h.get("key") == "gn_secret_api_key_777" for h in captured_headers)
        assert len(res_ctx.candidates) == 1
        assert res_ctx.metadata["greynoise_rate_limited"] == 1
        assert cfg.paths.blacklist_file.read_text(encoding="utf-8") == ""
        assert any(e.rate_limited for e in gn_events)
        assert any(d.severity == "warning" and "429" in d.title for d in diags)
    finally:
        db.close()


def test_secret_redaction_covers_base64_uris_and_tokens(monkeypatch):
    """Verify redaction strips plaintext UUIDs, vmess/ss Base64 secrets, extra sub URLs, and query tokens."""
    short_sub = "https://hidden-sub.example.net/feed/live.txt"
    long_sub = (
        "https://long-private-sub.example.org/org/team/feeds/v2ray/"
        "very/deep/secret/subscription/path/with/many/segments/nodes_list.txt"
    )
    assert len(long_sub) > 100
    monkeypatch.setenv("XFLOW_EXTRA_SUBSCRIPTIONS", f"{short_sub}\n{long_sub}?orig=1\n")
    monkeypatch.setenv("GREYNOISE_API_KEY", "gn_live_key_998877")

    vmess_payload = base64.b64encode(
        json.dumps({"v": "2", "ps": "SecretNode", "add": "198.51.100.99", "port": "443", "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}).encode()
    ).decode()
    vmess_uri = f"vmess://{vmess_payload}"
    red_vmess = redact_proxy_uri(vmess_uri)
    assert vmess_payload not in red_vmess
    assert "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" not in redact_text(vmess_uri)

    ss_creds = base64.b64encode(b"aes-256-gcm:superSecretPassword123").decode()
    ss_uri = f"ss://{ss_creds}@198.51.100.99:8388#Tag"
    red_ss = redact_proxy_uri(ss_uri)
    assert ss_creds not in red_ss

    secret_url = "https://sub.example.com/feed?token=my_private_tok_9876&api_key=abcxyz"
    red_url = redact_url(secret_url)
    assert "my_private" not in red_url
    assert "abcxyz" not in red_url
    assert "token=***" in red_url

    # Short & long (>100 char) XFLOW_EXTRA_SUBSCRIPTIONS with/without altered query params
    for probe_url in (
        short_sub,
        f"{short_sub}?token=supersecret999",
        long_sub,
        f"{long_sub}?orig=1",
        f"{long_sub}?token=altered_tok_12345",
    ):
        red = redact_url(probe_url)
        assert red == "[REDACTED_EXTRA_SUB]"
        assert "hidden-sub.example.net" not in red
        assert "long-private-sub.example.org" not in red
        assert "/feed/live.txt" not in red
        assert "/nodes_list.txt" not in red

        msg = redact_text(f"Ingest failed for {probe_url} (HTTP 502)")
        assert "[REDACTED_EXTRA_SUB]" in msg
        assert "hidden-sub.example.net" not in msg
        assert "long-private-sub.example.org" not in msg
        assert "/feed/live.txt" not in msg
        assert "/nodes_list.txt" not in msg

    assert "gn_live_key_998877" not in redact_text("request failed using key gn_live_key_998877")


def test_presenter_and_summary_fully_mask_long_extra_subscription(monkeypatch):
    """Verify CIEventSubscriber.on_ingest_progress and Step Summary never leak extra sub host/path."""
    from rich.console import Console
    from src.cli.presenter import CIEventSubscriber, build_github_step_summary_markdown
    from src.core.config import AppConfig
    from src.data.db import Database
    from src.events.bus import EventBus
    from src.events.models import IngestProgress
    from src.pipeline.context import PipelineContext

    long_sub = (
        "https://secret-provider.example.org/private/tenant/alpha/beta/gamma/"
        "subscriptions/xray/vless_all_nodes_feed_2026.txt"
    )
    assert len(long_sub) > 100
    monkeypatch.setenv("XFLOW_EXTRA_SUBSCRIPTIONS", f"{long_sub}\n")

    out_buf = io.StringIO()
    con = Console(file=out_buf, force_terminal=False, no_color=True, width=105)
    presenter = CIEventSubscriber(console=con, github_commands=True)
    presenter.on_ingest_progress(
        IngestProgress(
            source=f"{long_sub}?token=secret999",
            source_type="subscription",
            completed=1,
            total=1,
            extracted_count=5,
            parsed_count=5,
            http_status=200,
            elapsed_ms=42.0,
        )
    )
    rendered = out_buf.getvalue()
    assert "[REDACTED_EXTRA_SUB]" in rendered
    assert "secret-provider.example.org" not in rendered
    assert "vless_all_nodes_feed_2026.txt" not in rendered
    assert "secret999" not in rendered

    # Also verify Step Summary subrank leaderboard masks the URL completely
    ctx = PipelineContext(
        config=AppConfig(),
        db=MagicMock(spec=Database),
        event_bus=EventBus(),
        xray_binary=Path("xray"),
        workflow_name="subrank",
        source_scores={f"{long_sub}?token=secret999": 0.9123},
    )
    md = build_github_step_summary_markdown(
        ctx,
        {"workflow": "subrank", "status": "success", "elapsed_sec": 1.0, "surviving_count": 0, "min_nodes": 1, "publish_output": False},
        presenter,
    )
    assert "[REDACTED_EXTRA_SUB]" in md
    assert "secret-provider.example.org" not in md
    assert "vless_all_nodes_feed_2026.txt" not in md
