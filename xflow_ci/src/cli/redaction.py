"""Default secret redaction utilities for terminal output and diagnostic logs."""
from __future__ import annotations

import os
import re
import urllib.parse

PROXY_SCHEMES = ("vmess", "vless", "trojan", "ss", "socks", "wireguard")

_ENV_SECRET_KEYS = ("GREYNOISE_API_KEY", "XFLOW_GH_RELEASE_TOKEN", "GITHUB_TOKEN")
REDACTED_EXTRA_SUB = "[REDACTED_EXTRA_SUB]"


def _active_env_secrets() -> tuple[list[str], list[str]]:
    """Collect extra subscription URLs and single-line token secrets from environment."""
    extra_urls: list[str] = []
    raw_subs = os.environ.get("XFLOW_EXTRA_SUBSCRIPTIONS", "")
    for line in raw_subs.splitlines():
        clean = line.strip()
        if clean and not clean.startswith("#"):
            extra_urls.append(clean)

    tokens: list[str] = []
    for key in _ENV_SECRET_KEYS:
        val = os.environ.get(key, "").strip()
        if val:
            tokens.append(val)
    extra_urls.sort(key=len, reverse=True)
    tokens.sort(key=len, reverse=True)
    return extra_urls, tokens


def _redact_extra_sub_urls(text: str, extra_urls: list[str]) -> str:
    """Replace any XFLOW_EXTRA_SUBSCRIPTIONS URL (exact or with altered/added query) completely."""
    if not text or not extra_urls:
        return text
    patterns: list[str] = []
    seen: set[str] = set()
    for secret_url in extra_urls:
        base_url = secret_url.split("?", 1)[0].split("#", 1)[0].rstrip("/")
        for candidate in (secret_url, base_url):
            if candidate and "://" in candidate and candidate not in seen:
                seen.add(candidate)
                patterns.append(candidate)
    patterns.sort(key=len, reverse=True)
    out = text
    for pat in patterns:
        regex = re.compile(re.escape(pat) + r'(?:/[^\s<>"\'`]*)?(?:[?&#][^\s<>"\'`]*)?')
        out = regex.sub(REDACTED_EXTRA_SUB, out)
    return out

_SENSITIVE_QUERY_KEYS = frozenset({
    "token",
    "key",
    "api_key",
    "apikey",
    "secret",
    "auth",
    "pass",
    "password",
    "passwd",
    "sig",
    "signature",
    "uuid",
    "access_token",
    "jwt",
    "code",
    "pbk",
    "sid",
    "publickey",
    "privatekey",
})

_PROXY_URI_RE = re.compile(
    r'((?:vmess|vless|trojan|ss|socks|wireguard)://[^\s<>"\'`]+)',
    re.IGNORECASE,
)
_HTTP_URL_RE = re.compile(r'(https?://[^\s<>"\'`]+)', re.IGNORECASE)
_GITHUB_TOKEN_RE = re.compile(
    r"\b(gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{12,})\b"
)
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_INVALID_UUID_MSG_RE = re.compile(
    r"(?i)(Invalid UUID for (?:VLESS|VMESS):\s*['\"])([^'\"]+)(['\"])"
)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(token|password|passwd|secret|api_key|apikey|private_key|publickey|pbk|sid)"
    r"(\s*[=:]\s*)([^\s,;'\")\]\}]{6,})"
)


def mask_secret(value: str, prefix: int = 4, suffix: int = 4) -> str:
    """Mask a secret string while preserving safe truncated prefix/suffix context."""
    clean = str(value).strip()
    if not clean:
        return ""
    if "..." in clean or clean.startswith("****"):
        return clean
    length = len(clean)
    if length <= 4:
        return "****"
    if length <= prefix + suffix + 2:
        p = max(1, min(2, length // 3))
        s = 1 if length >= 6 else 0
        return f"{clean[:p]}***{clean[-s:]}" if s else f"{clean[:p]}***"
    return f"{clean[:prefix]}...{clean[-suffix:]}"


def _mask_opaque_segment(segment: str) -> str:
    """Mask long opaque token-like URL path segments while keeping normal readable paths."""
    if len(segment) < 20:
        return segment
    if segment.endswith((".yaml", ".yml", ".txt", ".csv", ".json", ".db", ".zip")):
        return segment
    has_digit = any(ch.isdigit() for ch in segment)
    has_alpha = any(ch.isalpha() for ch in segment)
    is_token_chars = all(ch.isalnum() or ch in "-_~." for ch in segment)
    if is_token_chars and ((has_digit and has_alpha) or len(segment) >= 28):
        return "***"
    return segment


def _redact_query_string(query: str) -> str:
    """Redact sensitive query parameter values while preserving parameter names and safe flags."""
    if not query:
        return ""
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    if not pairs:
        return query
    redacted_parts: list[str] = []
    for k, v in pairs:
        k_lower = k.lower()
        if k_lower in _SENSITIVE_QUERY_KEYS or (
            v and len(v) >= 24 and not v.isdigit() and k_lower not in ("sni", "host", "path", "fp", "flow", "alpn", "type", "security")
        ):
            masked_val = "***" if v else ""
            redacted_parts.append(f"{k}={masked_val}")
        else:
            redacted_parts.append(f"{k}={v}" if v != "" else k)
    return "&".join(redacted_parts)


def _strip_trailing(text: str, chars: tuple[str, ...], dot_guard: bool = False) -> tuple[str, str]:
    """Strip trailing punctuation delimiters while optionally preserving single-dot hostnames."""
    trailing = ""
    while text and text[-1] in chars:
        if dot_guard and text[-1] == "." and text.count(".") == 1:
            break
        trailing = text[-1] + trailing
        text = text[:-1]
    return text, trailing


def redact_proxy_uri(uri: str) -> str:
    """Mask credentials, UUIDs, private keys, and Base64 payloads inside proxy share URIs."""
    if not uri or "://" not in uri:
        return uri

    scheme, rest = uri.split("://", 1)
    scheme_lower = scheme.lower()
    if scheme_lower not in PROXY_SCHEMES:
        return uri

    rest, trailing_punct = _strip_trailing(rest, (")", "]", ",", ";"))

    remark_part = ""
    if "#" in rest:
        body, remark = rest.split("#", 1)
        remark_part = f"#{redact_text(remark)}"
    else:
        body = rest

    if scheme_lower in ("vmess", "ss") and "@" not in body:
        payload_part = body
        query_part = ""
        if "?" in body:
            payload_part, query_raw = body.split("?", 1)
            query_part = f"?{_redact_query_string(query_raw)}"
        masked_payload = "***"
        return f"{scheme}://{masked_payload}{query_part}{remark_part}{trailing_punct}"

    if "@" in body:
        userinfo, host_and_query = body.split("@", 1)
        if scheme_lower in ("socks",) and ":" in userinfo:
            user, pwd = userinfo.split(":", 1)
            masked_userinfo = "***:***"
        else:
            masked_userinfo = "***"
    else:
        masked_userinfo = ""
        host_and_query = body

    if "?" in host_and_query:
        host_part, query_raw = host_and_query.split("?", 1)
        query_part = f"?{_redact_query_string(query_raw)}"
    else:
        host_part = host_and_query
        query_part = ""

    prefix_at = f"{masked_userinfo}@" if masked_userinfo else ""
    return f"{scheme}://{prefix_at}{host_part}{query_part}{remark_part}{trailing_punct}"


def redact_url(url: str) -> str:
    """Mask private env URLs, credentials, query secrets, and opaque token path segments."""
    if not url:
        return ""
    extra_urls, env_tokens = _active_env_secrets()
    clean_url = _redact_extra_sub_urls(url.strip(), extra_urls)
    if clean_url == REDACTED_EXTRA_SUB or REDACTED_EXTRA_SUB in clean_url:
        return REDACTED_EXTRA_SUB
    for secret_tok in env_tokens:
        if secret_tok in clean_url:
            clean_url = clean_url.replace(secret_tok, "***")
    url = clean_url
    lower = url.lower()
    if any(lower.startswith(f"{s}://") for s in PROXY_SCHEMES):
        return redact_proxy_uri(url)

    core, trailing_punct = _strip_trailing(url, (")", "]", ",", ";", "."), dot_guard=True)

    try:
        parts = urllib.parse.urlsplit(core)
    except ValueError:
        return url

    if not parts.scheme or not parts.netloc:
        return url

    netloc = parts.netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        if ":" in userinfo:
            user, pwd = userinfo.split(":", 1)
            netloc = f"{mask_secret(user, 2, 2)}:{mask_secret(pwd, 2, 2)}@{hostport}"
        else:
            netloc = f"{mask_secret(userinfo, 2, 2)}@{hostport}"

    if parts.path:
        segs = parts.path.split("/")
        redacted_segs = [_mask_opaque_segment(seg) for seg in segs]
        path = "/".join(redacted_segs)
    else:
        path = ""

    query = _redact_query_string(parts.query)
    fragment = redact_text(parts.fragment) if parts.fragment else ""
    rebuilt = urllib.parse.urlunsplit((parts.scheme, netloc, path, query, fragment))
    return f"{rebuilt}{trailing_punct}"


def redact_text(text: str) -> str:
    """Redact env secrets, tokens, UUIDs, HTTP query secrets, and proxy URIs from arbitrary text."""
    if not text:
        return ""

    out = text
    extra_urls, env_tokens = _active_env_secrets()
    out = _redact_extra_sub_urls(out, extra_urls)
    for secret_tok in env_tokens:
        if secret_tok in out:
            out = out.replace(secret_tok, "***")

    out = _PROXY_URI_RE.sub(lambda m: redact_proxy_uri(m.group(1)), out)
    out = _HTTP_URL_RE.sub(lambda m: redact_url(m.group(1)), out)
    out = _GITHUB_TOKEN_RE.sub("***", out)
    out = _BEARER_RE.sub(lambda m: f"{m.group(1)}***", out)
    out = _INVALID_UUID_MSG_RE.sub(
        lambda m: f"{m.group(1)}***{m.group(3)}",
        out,
    )
    out = _UUID_RE.sub("***", out)
    out = _KV_SECRET_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}***",
        out,
    )
    return out
