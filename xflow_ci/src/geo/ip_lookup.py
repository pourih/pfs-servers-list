"""GeoIP resolution service with cache-first reuse and HTTP 429 rate-limit awareness."""
from __future__ import annotations

import asyncio
import logging
import re
from typing import Any
import httpx

from src.data.db import Database
from src.geo.google_check import (
    DEFAULT_BLOCKED_COUNTRIES,
    detect_google_country_detailed,
    is_country_blocked,
)

logger = logging.getLogger(__name__)


def country_code_to_flag(country_code: str | None) -> str:
    """Convert 2-letter ISO country code into Unicode regional indicator flag or globe."""
    if not country_code:
        return "🌐"
    clean = country_code.strip().upper()
    if len(clean) != 2 or not clean.isalpha() or clean == "XX":
        return "🌐"
    try:
        return chr(0x1F1E6 + ord(clean[0]) - ord("A")) + chr(0x1F1E6 + ord(clean[1]) - ord("A"))
    except Exception:
        return "🌐"


def clean_isp_name(isp: str) -> str:
    """Normalize ISP string by removing legal suffixes, trailing punctuation, and AS numbers."""
    if not isp:
        return "Unknown"
    cleaned = re.sub(r"^AS\d+\s+", "", isp, flags=re.IGNORECASE)
    cleaned = re.sub(
        r"\b(Inc\.?|LLC|Ltd\.?|Corp\.?|Corporation|GmbH|B\.?V\.?|S\.?A\.?|S\.?R\.?L\.?|Co\.?|Limited)\b",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"[\s,./-]+(?=[\s,./-])", "", cleaned)
    cleaned = re.sub(r"[\s,./-]+$", "", cleaned).strip()
    cleaned = re.sub(r"^[\s,./-]+", "", cleaned).strip()
    return cleaned or isp[:24]


class GeoLookupService:
    """Resolves proxy exit IP, country code, city, ISP name, and Google perception."""

    def __init__(self, db: Database, cache_ttl_days: int = 14) -> None:
        self.db = db
        self.cache_ttl_days = cache_ttl_days

    async def _query_geoip_apis_detailed(
        self,
        client: httpx.AsyncClient,
        timeout_sec: float,
    ) -> tuple[str, str, str, str, str | None, bool]:
        """Query GeoJS -> ip-api -> ipwho.is and report rate_limited status explicitly."""
        errors: list[str] = []
        rate_limited = False

        # 1. Primary: GeoJS
        for attempt in range(2):
            try:
                resp = await client.get("https://get.geojs.io/v1/ip/geo.json", timeout=timeout_sec)
                if resp.status_code == 200:
                    data = resp.json()
                    ip = str(data.get("ip", "")).strip()
                    cc = str(data.get("country_code", "")).upper()
                    city = str(data.get("city", "") or "").strip()
                    isp = str(data.get("organization_name") or data.get("organization") or "").strip()
                    if ip and cc and cc != "XX":
                        return ip, cc, city, clean_isp_name(isp), None, False
                    errors.append("GeoJS incomplete response")
                    break
                if resp.status_code == 429:
                    rate_limited = True
                    errors.append("GeoJS HTTP 429 rate limited")
                    if attempt == 0:
                        await asyncio.sleep(0.5)
                        continue
                else:
                    errors.append(f"GeoJS HTTP {resp.status_code}")
                    break
            except Exception as err:
                errors.append(f"GeoJS: {err}")
                break

        # 2. Backup: ip-api.com (45 req/min per IP)
        try:
            resp = await client.get(
                "http://ip-api.com/json/?fields=status,countryCode,city,isp,query",
                timeout=timeout_sec,
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "success":
                    ip = str(data.get("query", "")).strip()
                    cc = str(data.get("countryCode", "")).upper()
                    city = str(data.get("city", "") or "").strip()
                    isp = str(data.get("isp", "")).strip()
                    if ip and cc and cc != "XX":
                        return ip, cc, city, clean_isp_name(isp), None, False
                errors.append("ip-api incomplete response")
            elif resp.status_code == 429:
                rate_limited = True
                errors.append("ip-api HTTP 429 rate limited")
            else:
                errors.append(f"ip-api HTTP {resp.status_code}")
        except Exception as err:
            errors.append(f"ip-api: {err}")

        # 3. Fallback: ipwho.is (10k/month cap)
        try:
            resp = await client.get("https://ipwho.is/", timeout=timeout_sec)
            if resp.status_code == 200:
                data = resp.json()
                if data.get("success"):
                    ip = str(data.get("ip", "")).strip()
                    cc = str(data.get("country_code", "")).upper()
                    city = str(data.get("city", "") or "").strip()
                    isp = str(data.get("connection", {}).get("isp", "")).strip()
                    if ip and cc and cc != "XX":
                        return ip, cc, city, clean_isp_name(isp), None, False
                msg = str(data.get("message", "") or "unsuccessful response")
                if "limit" in msg.lower() or "rate" in msg.lower():
                    rate_limited = True
                errors.append(f"ipwho.is: {msg}")
            elif resp.status_code == 429:
                rate_limited = True
                errors.append("ipwho.is HTTP 429 rate limited")
            else:
                errors.append(f"ipwho.is HTTP {resp.status_code}")
        except Exception as err:
            errors.append(f"ipwho.is: {err}")

        return "", "XX", "", "Unknown", (errors[-1] if errors else "GeoIP lookup failed"), rate_limited

    async def _query_geoip_apis(
        self,
        client: httpx.AsyncClient,
        timeout_sec: float,
    ) -> tuple[str, str, str]:
        """Legacy 3-tuple wrapper."""
        ip, cc, _, isp, _, _ = await self._query_geoip_apis_detailed(client, timeout_sec)
        return ip, cc, isp

    async def resolve_node_geo(
        self,
        proxy_url: str,
        timeout_sec: float = 6.0,
        check_google: bool = True,
        blocked_countries: list[str] | None = None,
    ) -> dict[str, Any]:
        """Resolve node exit IP and geolocation through proxy, checking cache first."""
        blocked_list = blocked_countries or DEFAULT_BLOCKED_COUNTRIES

        async with httpx.AsyncClient(proxy=proxy_url, verify=False, timeout=timeout_sec) as client:
            exit_ip, country_code, exit_city, isp, geo_err, geo_rl = await self._query_geoip_apis_detailed(
                client, timeout_sec=min(timeout_sec, 3.5)
            )

            cached = self.db.get_cached_geo(exit_ip, ttl_days=self.cache_ttl_days) if exit_ip else None
            if cached:
                country_code = cached.get("country_code") or country_code
                exit_city = cached.get("exit_city") or exit_city
                isp = cached.get("isp") or isp
                google_country = cached.get("google_country") or ""
                is_google_bad = bool(cached.get("is_google_bad"))
                is_blocked = (
                    is_country_blocked(country_code, blocked_list)
                    or is_country_blocked(google_country, blocked_list)
                    or is_google_bad
                )
                return {
                    "exit_ip": exit_ip,
                    "country_code": country_code,
                    "exit_city": exit_city,
                    "isp": isp,
                    "google_country": google_country,
                    "is_google_bad": is_google_bad,
                    "is_blocked": is_blocked,
                    "last_error": None,
                    "rate_limited": False,
                }

            google_country = ""
            is_google_bad = False
            google_err: str | None = None
            google_rl = False
            if check_google:
                try:
                    g_cc, g_bad, google_err, google_rl = await detect_google_country_detailed(
                        client, timeout_sec=min(timeout_sec, 4.0)
                    )
                    google_country = g_cc or ""
                    is_google_bad = g_bad
                except Exception as err:
                    google_err = str(err)

            is_blocked = (
                is_country_blocked(country_code, blocked_list)
                or is_country_blocked(google_country, blocked_list)
                or is_google_bad
            )

            if exit_ip and not (google_rl and not google_country):
                self.db.set_cached_geo(
                    exit_ip,
                    {
                        "country_code": country_code,
                        "exit_city": exit_city,
                        "isp": isp,
                        "google_country": google_country,
                        "is_google_bad": is_google_bad,
                    },
                )

            return {
                "exit_ip": exit_ip,
                "country_code": country_code,
                "exit_city": exit_city,
                "isp": isp,
                "google_country": google_country,
                "is_google_bad": is_google_bad,
                "is_blocked": is_blocked,
                "last_error": geo_err or google_err,
                "rate_limited": bool(geo_rl or google_rl),
            }
