"""Google exit country detection and banned geography verification with 429 awareness."""
from __future__ import annotations

import re
from typing import Sequence
import httpx

COUNTRY_CODE_RE = re.compile(r"^[A-Z]{2}$")

BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)
HTML_HEADERS = {
    "User-Agent": BROWSER_UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Upgrade-Insecure-Requests": "1",
}

LANG_RE = re.compile(r'<html[^>]*\blang\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)

DEFAULT_BLOCKED_COUNTRIES = ["IR", "RU", "CN"]

EXPLICIT_LANG_TO_CC: dict[str, str] = {
    "fa": "IR",
    "fa-ir": "IR",
    "en-ir": "IR",
    "ru": "RU",
    "ru-ru": "RU",
    "en-ru": "RU",
}

BARE_LANG_TO_CC: dict[str, str] = {
    "en": "US",
    "fa": "IR",
    "ru": "RU",
    "ja": "JP",
    "zh": "CN",
    "zh-cn": "CN",
    "zh-tw": "TW",
    "ko": "KR",
    "ar": "SA",
    "he": "IL",
    "hi": "IN",
    "uk": "UA",
    "tr": "TR",
    "th": "TH",
    "vi": "VN",
    "id": "ID",
    "ms": "MY",
    "pl": "PL",
    "nl": "NL",
    "de": "DE",
    "fr": "FR",
    "it": "IT",
    "es": "ES",
    "pt": "PT",
    "sv": "SE",
    "no": "NO",
    "da": "DK",
    "fi": "FI",
    "el": "GR",
    "hu": "HU",
    "ro": "RO",
    "cs": "CZ",
    "sk": "SK",
    "bg": "BG",
    "hr": "HR",
    "sr": "RS",
}


def extract_html_lang(html: str) -> str:
    """Extract <html lang="..."> attribute from HTML string."""
    m = LANG_RE.search(html[:8192])
    return m.group(1).strip().lower() if m else ""


def lang_to_country_code(lang: str | None) -> str | None:
    """Map HTML lang attribute to 2-letter ISO country code."""
    if not lang:
        return None
    clean = lang.strip().lower().replace("_", "-")
    if clean in EXPLICIT_LANG_TO_CC:
        return EXPLICIT_LANG_TO_CC[clean]
    if clean in BARE_LANG_TO_CC:
        return BARE_LANG_TO_CC[clean]
    if "-" in clean:
        parts = [p for p in clean.split("-") if p]
        for part in reversed(parts):
            if len(part) == 2 and part.isalpha():
                return part.upper()
    if len(clean) == 2 and clean.isalpha():
        return clean.upper()
    return None


def parse_google_country_from_html(html: str) -> str | None:
    """Parse Google country code from HTML attributes, meta tags, or hidden fields."""
    if not html:
        return None

    lang = extract_html_lang(html)
    if lang:
        cc = lang_to_country_code(lang)
        if cc:
            return cc

    m = re.search(r'name=["\']gl["\']\s+value=["\']([A-Z]{2})["\']', html, re.IGNORECASE)
    if m:
        return m.group(1).upper()

    m = re.search(r'data-(?:country|region)=["\']([A-Z]{2})["\']', html, re.IGNORECASE)
    if m:
        return m.group(1).upper()

    m = re.search(r'["\'](?:current_country|countryCode|region)["\']\s*:\s*["\']([A-Z]{2})["\']', html, re.IGNORECASE)
    if m:
        return m.group(1).upper()

    return None


def is_country_blocked(country_code: str | None, blocked_list: Sequence[str]) -> bool:
    """Check if the country code is in the list of blocked/banned jurisdictions."""
    if not country_code:
        return False
    clean = country_code.strip().upper()
    blocked_set = {c.strip().upper() for c in blocked_list if c.strip()}
    return clean in blocked_set


async def detect_google_country_detailed(
    client: httpx.AsyncClient,
    timeout_sec: float = 5.0,
) -> tuple[str | None, bool, str | None, bool]:
    """
    Query Google through the proxied client to detect exit country code.
    Returns (country_code, is_google_bad, last_error, rate_limited).
    """
    primary_url = "https://www.google.com/"
    fallback_url = "https://www.google.com/preferences?hl=en"

    detected: str | None = None
    last_error: str | None = None
    rate_limited = False

    for label, url in (("primary", primary_url), ("fallback", fallback_url)):
        try:
            resp = await client.get(url, timeout=timeout_sec, headers=HTML_HEADERS)
            if resp.status_code == 200:
                detected = parse_google_country_from_html(resp.text)
                if detected:
                    return detected, is_country_blocked(detected, DEFAULT_BLOCKED_COUNTRIES), None, False
                last_error = f"Google {label} HTML lacked country marker"
            elif resp.status_code in (429, 503):
                rate_limited = True
                last_error = f"Google {label} HTTP {resp.status_code} rate limited"
            elif resp.status_code in (301, 302) and "/sorry/" in str(resp.headers.get("location", "")).lower():
                rate_limited = True
                last_error = f"Google {label} redirected to /sorry/ rate-limit challenge"
            else:
                last_error = f"Google {label} HTTP {resp.status_code}"
        except Exception as err:
            last_error = f"Google {label} error: {err}"

    is_bad = is_country_blocked(detected, DEFAULT_BLOCKED_COUNTRIES)
    return detected, is_bad, last_error, rate_limited


async def detect_google_country(
    client: httpx.AsyncClient,
    timeout_sec: float = 5.0,
) -> tuple[str | None, bool]:
    """Legacy 2-tuple wrapper returning (country_code, is_google_bad)."""
    detected, is_bad, _, _ = await detect_google_country_detailed(client, timeout_sec=timeout_sec)
    return detected, is_bad
