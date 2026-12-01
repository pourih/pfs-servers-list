"""Multi-scheme proxy URI parser, serializer, and subscription extractor."""
from __future__ import annotations

import base64
import binascii
import json
import re
import urllib.parse
from dataclasses import dataclass, field

from src.parser.fingerprint import generate_node_id

SCHEMES = ("vmess://", "vless://", "trojan://", "ss://", "socks://", "wireguard://")
URI_REGEX = re.compile(r'((?:vmess|vless|trojan|ss|socks|wireguard)://[^\s<>"\']+)', re.IGNORECASE)


def safe_b64decode(payload: str) -> bytes:
    """Decode URL-safe or standard Base64 with tolerant padding."""
    clean = re.sub(r"[\s\r\n]", "", payload).replace("-", "+").replace("_", "/")
    if not clean:
        return b""
    clean += "=" * (-len(clean) % 4)
    try:
        return base64.b64decode(clean.encode("ascii", errors="ignore"))
    except (binascii.Error, ValueError):
        return b""


def safe_b64encode(data: bytes) -> str:
    """Encode bytes into standard UTF-8 Base64."""
    return base64.b64encode(data).decode("utf-8")


@dataclass
class ParsedNode:
    """Normalized representation of a parsed proxy URI."""

    raw_uri: str
    protocol: str
    address: str
    port: int
    uuid_or_password: str = ""
    method: str = ""
    security: str = "none"
    transport_network: str = "tcp"
    sni: str = ""
    host: str = ""
    path_or_service_name: str = ""
    reality_pbk: str = ""
    reality_sid: str = ""
    reality_fp: str = ""
    reality_spx: str = ""
    flow: str = ""
    header_type: str = "none"
    alpn: str = ""
    allow_insecure: bool = False
    remark: str = ""
    extra_params: dict[str, str] = field(default_factory=dict)
    vmess_json_format: bool = False
    node_id: str = ""

    def __post_init__(self) -> None:
        if not self.node_id:
            self.node_id = generate_node_id(self)


def _split_host_port(netloc: str, default_port: int = 443) -> tuple[str, int]:
    """Split host and port, handling IPv6 bracket notation cleanly."""
    clean = netloc.strip()
    if not clean:
        return "", default_port
    if clean.startswith("[") and "]" in clean:
        host_part, _, port_part = clean.partition("]")
        try:
            port_str = port_part.lstrip(":")
            return host_part.lstrip("["), int(port_str) if port_str else default_port
        except ValueError:
            return host_part.lstrip("["), default_port
    if ":" in clean:
        host, port_str = clean.rsplit(":", 1)
        try:
            return host.strip(), int(port_str)
        except ValueError:
            return clean, default_port
    return clean, default_port


def _clean_query_token(raw: str) -> str:
    """Normalize a query value by unquoting, lowercasing, and stripping trailing delimiters."""
    val = urllib.parse.unquote(raw).lower().strip()
    for sep in ("?", "#", "%"):
        val = val.split(sep, 1)[0]
    return val


def _parse_url_node(
    uri: str,
    protocol: str,
    default_security: str = "none",
    require_credential: bool = True,
) -> ParsedNode | None:
    """Parse URL-formatted proxy URIs (vless://, trojan://, and URL-style vmess://)."""
    try:
        parsed = urllib.parse.urlparse(uri)
        query = urllib.parse.parse_qs(parsed.query)
        netloc = parsed.netloc.split("@")[-1] if "@" in parsed.netloc else parsed.netloc
        address, port = _split_host_port(netloc, 443)
        credential = parsed.username or ""
        if not address or port <= 0 or (require_credential and not credential):
            return None

        sni = query.get("sni", [""])[0]
        host = query.get("host", [""])[0]
        return ParsedNode(
            raw_uri=uri,
            protocol=protocol,
            address=address,
            port=port,
            uuid_or_password=credential,
            security=_clean_query_token(query.get("security", [default_security])[0]) or default_security,
            transport_network=_clean_query_token(query.get("type", ["tcp"])[0]) or "tcp",
            sni=sni or host,
            host=host,
            path_or_service_name=query.get("path", [""])[0] or query.get("serviceName", [""])[0],
            reality_pbk=query.get("pbk", [""])[0],
            reality_sid=query.get("sid", [""])[0],
            reality_fp=query.get("fp", [""])[0],
            reality_spx=query.get("spx", [""])[0],
            flow=query.get("flow", [""])[0],
            header_type=query.get("headerType", ["none"])[0],
            alpn=query.get("alpn", [""])[0],
            remark=urllib.parse.unquote(parsed.fragment).strip(),
        )
    except Exception:
        return None


def _parse_vmess(uri: str) -> ParsedNode | None:
    """Parse Base64-JSON or URL-style vmess:// share links."""
    raw = uri[8:]
    if "@" not in raw and "?" not in raw:
        try:
            raw_b64, remark_frag = (raw.split("#", 1) + [""])[:2]
            decoded = safe_b64decode(raw_b64)
            if decoded:
                data = json.loads(decoded.decode("utf-8", errors="ignore"))
                address = str(data.get("add", "")).strip()
                port = int(data.get("port", 0) or 0)
                uid = str(data.get("id", "")).strip()
                if address and port > 0 and uid:
                    host = str(data.get("host", "")).strip()
                    tls_raw = str(data.get("tls", "")).strip().lower()
                    return ParsedNode(
                        raw_uri=uri,
                        protocol="vmess",
                        address=address,
                        port=port,
                        uuid_or_password=uid,
                        method=str(data.get("scy", "auto")).strip(),
                        security="tls" if tls_raw in ("tls", "1", "true") else "none",
                        transport_network=str(data.get("net", "tcp")).strip().lower(),
                        sni=str(data.get("sni", "")).strip() or host,
                        host=host,
                        path_or_service_name=str(data.get("path", "")).strip(),
                        header_type=str(data.get("type", "none")).strip(),
                        alpn=str(data.get("alpn", "")).strip(),
                        reality_fp=str(data.get("fp", "")).strip(),
                        remark=urllib.parse.unquote(remark_frag).strip() or str(data.get("ps", "")).strip(),
                        vmess_json_format=True,
                    )
        except Exception:
            pass
    return _parse_url_node(uri, "vmess", require_credential=False)


def _parse_ss(uri: str) -> ParsedNode | None:
    """Parse SIP002 or legacy Base64 ss:// share links."""
    try:
        payload, remark_part = (uri[5:].split("#", 1) + [""])[:2]
        remark = urllib.parse.unquote(remark_part).strip()
        method = password = address = ""
        port = 0

        if "@" in payload:
            userinfo, hostport = payload.split("@", 1)
            hostport = hostport.split("/")[0].split("?")[0]
            try:
                decoded = safe_b64decode(userinfo).decode("utf-8")
                method, password = decoded.split(":", 1) if ":" in decoded else (decoded, "")
            except Exception:
                if ":" in userinfo:
                    method, password = userinfo.split(":", 1)
            address, port = _split_host_port(hostport, 8388)
        else:
            decoded = safe_b64decode(payload.split("?")[0].split("/")[0]).decode("utf-8")
            if "@" in decoded and ":" in decoded:
                userinfo, hostport = decoded.split("@", 1)
                if ":" in userinfo:
                    method, password = userinfo.split(":", 1)
                address, port = _split_host_port(hostport, 8388)

        if not address or port <= 0:
            return None
        return ParsedNode(
            raw_uri=uri,
            protocol="ss",
            address=address,
            port=port,
            uuid_or_password=password,
            method=method,
            remark=remark,
        )
    except Exception:
        return None


def _parse_socks(uri: str) -> ParsedNode | None:
    """Parse socks:// proxy URIs."""
    try:
        parsed = urllib.parse.urlparse(uri)
        user, pwd = parsed.username or "", parsed.password or ""
        if user and not pwd:
            try:
                decoded = safe_b64decode(user).decode("utf-8")
                if ":" in decoded:
                    user, pwd = decoded.split(":", 1)
            except Exception:
                pass
        return ParsedNode(
            raw_uri=uri,
            protocol="socks",
            address=parsed.hostname or "",
            port=parsed.port or 1080,
            uuid_or_password=f"{user}:{pwd}" if user else "",
            remark=urllib.parse.unquote(parsed.fragment).strip(),
        )
    except Exception:
        return None


def _parse_wireguard(uri: str) -> ParsedNode | None:
    """Parse wireguard:// proxy URIs."""
    try:
        parsed = urllib.parse.urlparse(uri)
        query = urllib.parse.parse_qs(parsed.query)
        return ParsedNode(
            raw_uri=uri,
            protocol="wireguard",
            address=parsed.hostname or "",
            port=parsed.port or 51820,
            uuid_or_password=parsed.username or "",
            reality_pbk=query.get("publickey", [""])[0],
            remark=urllib.parse.unquote(parsed.fragment).strip(),
            extra_params={k: v[0] for k, v in query.items()},
        )
    except Exception:
        return None


def parse_uri(uri: str) -> ParsedNode | None:
    """Parse a single proxy share URI into a ParsedNode, or return None if invalid."""
    clean = uri.strip()
    if not clean or clean.startswith("#"):
        return None
    low = clean.lower()
    if low.startswith("vmess://"):
        return _parse_vmess(clean)
    if low.startswith("vless://"):
        return _parse_url_node(clean, "vless", default_security="none")
    if low.startswith("trojan://"):
        return _parse_url_node(clean, "trojan", default_security="tls")
    if low.startswith("ss://"):
        return _parse_ss(clean)
    if low.startswith("socks://"):
        return _parse_socks(clean)
    if low.startswith("wireguard://"):
        return _parse_wireguard(clean)
    return None


def serialize_uri(node: ParsedNode, new_remark: str | None = None) -> str:
    """Serialize a ParsedNode back to a canonical proxy share URI."""
    remark = new_remark if new_remark is not None else node.remark
    encoded_remark = urllib.parse.quote(remark)
    addr = f"[{node.address}]" if ":" in node.address and not node.address.startswith("[") else node.address

    if node.protocol == "vmess":
        vmess = {
            "v": "2",
            "ps": remark,
            "add": node.address,
            "port": node.port,
            "id": node.uuid_or_password,
            "aid": "0",
            "scy": node.method or "auto",
            "net": node.transport_network or "tcp",
            "type": node.header_type or "none",
            "host": node.host or "",
            "path": node.path_or_service_name or "",
            "tls": "tls" if node.security == "tls" else "",
            "sni": node.sni or node.host or "",
            "alpn": node.alpn or "",
            "fp": node.reality_fp or "",
        }
        return f"vmess://{safe_b64encode(json.dumps(vmess, separators=(',', ':')).encode('utf-8'))}"

    if node.protocol in ("vless", "trojan"):
        query: dict[str, str] = {
            "type": node.transport_network or "tcp",
            "security": node.security or ("tls" if node.protocol == "trojan" else "none"),
        }
        if node.sni:
            query["sni"] = node.sni
        if node.host and (node.protocol == "trojan" or node.host != node.sni):
            query["host"] = node.host
        if node.path_or_service_name:
            query["serviceName" if node.transport_network == "grpc" else "path"] = node.path_or_service_name
        if node.protocol == "vless":
            for key, val in (
                ("pbk", node.reality_pbk),
                ("sid", node.reality_sid),
                ("spx", node.reality_spx),
                ("flow", node.flow),
            ):
                if val:
                    query[key] = val
            if node.header_type and node.header_type != "none":
                query["headerType"] = node.header_type
        if node.alpn:
            query["alpn"] = node.alpn
        if node.reality_fp:
            query["fp"] = node.reality_fp
        return f"{node.protocol}://{node.uuid_or_password}@{addr}:{node.port}?{urllib.parse.urlencode(query)}#{encoded_remark}"

    if node.protocol in ("ss", "shadowsocks"):
        cred = safe_b64encode(f"{node.method}:{node.uuid_or_password}".encode("utf-8"))
        return f"ss://{cred}@{addr}:{node.port}#{encoded_remark}"
    if node.protocol == "socks":
        userinfo = f"{node.uuid_or_password}@" if node.uuid_or_password else ""
        return f"socks://{userinfo}{addr}:{node.port}#{encoded_remark}"
    if node.protocol == "wireguard":
        params = {**node.extra_params, **({"publickey": node.reality_pbk} if node.reality_pbk else {})}
        return f"wireguard://{node.uuid_or_password}@{addr}:{node.port}?{urllib.parse.urlencode(params)}#{encoded_remark}"
    return node.raw_uri


def extract_uris_from_text(content: str) -> list[str]:
    """Extract deduplicated proxy URIs from raw or Base64-encoded subscription content."""
    target = content.strip()
    if not target:
        return []
    if not any(prefix in target for prefix in SCHEMES):
        try:
            decoded = safe_b64decode(target).decode("utf-8", errors="ignore")
            if any(prefix in decoded for prefix in SCHEMES):
                target = decoded
        except Exception:
            pass

    uris: list[str] = []
    seen: set[str] = set()
    for line in target.splitlines():
        clean_line = line.strip()
        if (
            clean_line
            and not clean_line.startswith("#")
            and any(clean_line.lower().startswith(prefix) for prefix in SCHEMES)
            and clean_line not in seen
        ):
            seen.add(clean_line)
            uris.append(clean_line)

    if not uris:
        for match in URI_REGEX.finditer(target):
            uri = match.group(1).strip()
            if uri not in seen:
                seen.add(uri)
                uris.append(uri)
    return uris
