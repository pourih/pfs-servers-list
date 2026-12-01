"""Multi-scheme proxy URI parser, serializer, and subscription extractor."""
from __future__ import annotations

import base64
import binascii
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from src.parser.fingerprint import generate_node_id

URI_REGEX = re.compile(r'((?:vmess|vless|trojan|ss|socks|wireguard)://[^\s<>"\']+)', re.IGNORECASE)


def safe_b64decode(payload: str) -> bytes:
    """Decode standard or URL-safe Base64 with automatic padding repair."""
    clean = re.sub(r"[\s\r\n]", "", payload)
    if not clean:
        return b""
    clean = clean.replace("-", "+").replace("_", "/")
    missing = len(clean) % 4
    if missing:
        clean += "=" * (4 - missing)
    try:
        return base64.b64decode(clean.encode("ascii", errors="ignore"))
    except (binascii.Error, ValueError):
        return b""


def safe_b64encode(data: bytes) -> str:
    """Encode bytes to UTF-8 base64 string without trailing newlines."""
    return base64.b64encode(data).decode("utf-8")


@dataclass
class ParsedNode:
    """Canonical domain entity representing a parsed proxy node configuration."""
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
    """Safely split hostname and port from a URL netloc, handling IPv6 brackets."""
    clean = netloc.strip()
    if not clean:
        return "", default_port

    if clean.startswith("[") and "]" in clean:
        host_part, _, port_part = clean.partition("]")
        host = host_part.lstrip("[")
        port_str = port_part.lstrip(":")
        try:
            return host, int(port_str) if port_str else default_port
        except ValueError:
            return host, default_port

    if ":" in clean:
        host, port_str = clean.rsplit(":", 1)
        try:
            return host.strip(), int(port_str)
        except ValueError:
            return clean, default_port

    return clean, default_port


def parse_uri(uri: str) -> ParsedNode | None:
    """Parse a proxy URI string into a canonical ParsedNode."""
    clean_uri = uri.strip()
    if not clean_uri or clean_uri.startswith("#"):
        return None

    lower_uri = clean_uri.lower()
    if lower_uri.startswith("vmess://"):
        return _parse_vmess(clean_uri)
    if lower_uri.startswith("vless://"):
        return _parse_vless(clean_uri)
    if lower_uri.startswith("trojan://"):
        return _parse_trojan(clean_uri)
    if lower_uri.startswith("ss://"):
        return _parse_ss(clean_uri)
    if lower_uri.startswith("socks://"):
        return _parse_socks(clean_uri)
    if lower_uri.startswith("wireguard://"):
        return _parse_wireguard(clean_uri)

    return None


def _parse_vmess(uri: str) -> ParsedNode | None:
    """Parse vmess:// URI from standard Base64 JSON or URL query format."""
    raw_payload = uri[8:]

    # Format 1: Base64 JSON (V2RayN standard)
    if "@" not in raw_payload and "?" not in raw_payload:
        try:
            raw_b64 = raw_payload
            remark_fragment = ""
            if "#" in raw_b64:
                raw_b64, remark_fragment = raw_b64.split("#", 1)
                remark_fragment = urllib.parse.unquote(remark_fragment).strip()

            decoded_bytes = safe_b64decode(raw_b64)
            if not decoded_bytes:
                return None
            data = json.loads(decoded_bytes.decode("utf-8", errors="ignore"))

            address = str(data.get("add", "")).strip()
            port = int(data.get("port", 0) or 0)
            uuid = str(data.get("id", "")).strip()
            remark = remark_fragment or str(data.get("ps", "")).strip()
            net = str(data.get("net", "tcp")).strip().lower()
            header_type = str(data.get("type", "none")).strip()
            host = str(data.get("host", "")).strip()
            path = str(data.get("path", "")).strip()
            tls_val = str(data.get("tls", "")).strip().lower()
            security = "tls" if tls_val in ("tls", "1", "true") else "none"
            sni = str(data.get("sni", "")).strip() or host
            alpn = str(data.get("alpn", "")).strip()
            fp = str(data.get("fp", "")).strip()
            scy = str(data.get("scy", "auto")).strip()

            if not address or port <= 0 or not uuid:
                return None

            return ParsedNode(
                raw_uri=uri,
                protocol="vmess",
                address=address,
                port=port,
                uuid_or_password=uuid,
                method=scy,
                security=security,
                transport_network=net,
                sni=sni,
                host=host,
                path_or_service_name=path,
                header_type=header_type,
                alpn=alpn,
                reality_fp=fp,
                remark=remark,
                vmess_json_format=True,
            )
        except Exception:
            pass

    # Format 2: URL Query format
    try:
        parsed = urllib.parse.urlparse(uri)
        remark = urllib.parse.unquote(parsed.fragment).strip()
        query = urllib.parse.parse_qs(parsed.query)

        netloc_clean = parsed.netloc.split("@")[-1] if "@" in parsed.netloc else parsed.netloc
        address, port = _split_host_port(netloc_clean, 443)
        uuid = parsed.username or ""

        net = urllib.parse.unquote(query.get("type", ["tcp"])[0]).lower().strip()
        for sep in ("?", "#", "%"):
            if sep in net:
                net = net.split(sep)[0]
        if not net:
            net = "tcp"
        security = urllib.parse.unquote(query.get("security", ["none"])[0]).lower().strip()
        for sep in ("?", "#", "%"):
            if sep in security:
                security = security.split(sep)[0]
        sni = query.get("sni", [""])[0]
        host = query.get("host", [""])[0]
        path = query.get("path", [""])[0]
        alpn = query.get("alpn", [""])[0]
        fp = query.get("fp", [""])[0]
        header_type = query.get("headerType", ["none"])[0]

        if not address or port <= 0:
            return None

        return ParsedNode(
            raw_uri=uri,
            protocol="vmess",
            address=address,
            port=port,
            uuid_or_password=uuid,
            security=security,
            transport_network=net,
            sni=sni or host,
            host=host,
            path_or_service_name=path,
            header_type=header_type,
            alpn=alpn,
            reality_fp=fp,
            remark=remark,
            vmess_json_format=False,
        )
    except Exception:
        return None


def _parse_vless(uri: str) -> ParsedNode | None:
    """Parse vless:// URI including XTLS-Vision flow and Reality parameters."""
    try:
        parsed = urllib.parse.urlparse(uri)
        remark = urllib.parse.unquote(parsed.fragment).strip()
        query = urllib.parse.parse_qs(parsed.query)

        uuid = parsed.username or ""
        netloc_clean = parsed.netloc.split("@")[-1] if "@" in parsed.netloc else parsed.netloc
        address, port = _split_host_port(netloc_clean, 443)

        if not address or port <= 0 or not uuid:
            return None

        net = urllib.parse.unquote(query.get("type", ["tcp"])[0]).lower().strip()
        for sep in ("?", "#", "%"):
            if sep in net:
                net = net.split(sep)[0]
        if not net:
            net = "tcp"
        security = urllib.parse.unquote(query.get("security", ["none"])[0]).lower().strip()
        for sep in ("?", "#", "%"):
            if sep in security:
                security = security.split(sep)[0]
        sni = query.get("sni", [""])[0]
        host = query.get("host", [""])[0]
        path = query.get("path", [""])[0]
        service_name = query.get("serviceName", [""])[0]
        path_or_svc = path or service_name
        pbk = query.get("pbk", [""])[0]
        sid = query.get("sid", [""])[0]
        fp = query.get("fp", [""])[0]
        spx = query.get("spx", [""])[0]
        flow = query.get("flow", [""])[0]
        alpn = query.get("alpn", [""])[0]
        header_type = query.get("headerType", ["none"])[0]

        return ParsedNode(
            raw_uri=uri,
            protocol="vless",
            address=address,
            port=port,
            uuid_or_password=uuid,
            security=security,
            transport_network=net,
            sni=sni or host,
            host=host,
            path_or_service_name=path_or_svc,
            reality_pbk=pbk,
            reality_sid=sid,
            reality_fp=fp,
            reality_spx=spx,
            flow=flow,
            header_type=header_type,
            alpn=alpn,
            remark=remark,
        )
    except Exception:
        return None


def _parse_trojan(uri: str) -> ParsedNode | None:
    """Parse trojan:// URI."""
    try:
        parsed = urllib.parse.urlparse(uri)
        remark = urllib.parse.unquote(parsed.fragment).strip()
        query = urllib.parse.parse_qs(parsed.query)

        password = parsed.username or ""
        netloc_clean = parsed.netloc.split("@")[-1] if "@" in parsed.netloc else parsed.netloc
        address, port = _split_host_port(netloc_clean, 443)

        if not address or port <= 0 or not password:
            return None

        net = urllib.parse.unquote(query.get("type", ["tcp"])[0]).lower().strip()
        for sep in ("?", "#", "%"):
            if sep in net:
                net = net.split(sep)[0]
        if not net:
            net = "tcp"
        security = urllib.parse.unquote(query.get("security", ["tls"])[0]).lower().strip()
        for sep in ("?", "#", "%"):
            if sep in security:
                security = security.split(sep)[0]
        sni = query.get("sni", [""])[0]
        host = query.get("host", [""])[0]
        path = query.get("path", [""])[0]
        service_name = query.get("serviceName", [""])[0]
        path_or_svc = path or service_name
        alpn = query.get("alpn", [""])[0]
        fp = query.get("fp", [""])[0]
        header_type = query.get("headerType", ["none"])[0]

        return ParsedNode(
            raw_uri=uri,
            protocol="trojan",
            address=address,
            port=port,
            uuid_or_password=password,
            security=security,
            transport_network=net,
            sni=sni or host,
            host=host,
            path_or_service_name=path_or_svc,
            header_type=header_type,
            alpn=alpn,
            reality_fp=fp,
            remark=remark,
        )
    except Exception:
        return None


def _parse_ss(uri: str) -> ParsedNode | None:
    """Parse ss:// URI in both SIP002 and legacy Base64 formats."""
    try:
        payload = uri[5:]
        remark = ""
        if "#" in payload:
            payload, remark_part = payload.split("#", 1)
            remark = urllib.parse.unquote(remark_part).strip()

        method = ""
        password = ""
        address = ""
        port = 0

        # SIP002 format: ss://base64(method:password)@address:port
        if "@" in payload:
            userinfo_part, hostport_part = payload.split("@", 1)
            hostport_part = hostport_part.split("/")[0].split("?")[0]

            try:
                decoded = safe_b64decode(userinfo_part).decode("utf-8")
                if ":" in decoded:
                    method, password = decoded.split(":", 1)
                else:
                    method = decoded
            except Exception:
                if ":" in userinfo_part:
                    method, password = userinfo_part.split(":", 1)

            address, port = _split_host_port(hostport_part, 8388)
        else:
            # Legacy format: ss://base64(method:password@address:port)
            clean_payload = payload.split("?")[0].split("/")[0]
            decoded = safe_b64decode(clean_payload).decode("utf-8")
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
            security="none",
            transport_network="tcp",
            remark=remark,
        )
    except Exception:
        return None


def _parse_socks(uri: str) -> ParsedNode | None:
    """Parse socks:// URI."""
    try:
        parsed = urllib.parse.urlparse(uri)
        remark = urllib.parse.unquote(parsed.fragment).strip()
        address = parsed.hostname or ""
        port = parsed.port or 1080
        username = parsed.username or ""
        password = parsed.password or ""

        if username and not password:
            try:
                dec = safe_b64decode(username).decode("utf-8")
                if ":" in dec:
                    username, password = dec.split(":", 1)
            except Exception:
                pass

        cred = f"{username}:{password}" if username else ""
        return ParsedNode(
            raw_uri=uri,
            protocol="socks",
            address=address,
            port=port,
            uuid_or_password=cred,
            remark=remark,
        )
    except Exception:
        return None


def _parse_wireguard(uri: str) -> ParsedNode | None:
    """Parse wireguard:// URI."""
    try:
        parsed = urllib.parse.urlparse(uri)
        remark = urllib.parse.unquote(parsed.fragment).strip()
        query = urllib.parse.parse_qs(parsed.query)

        address = parsed.hostname or ""
        port = parsed.port or 51820
        private_key = parsed.username or ""
        public_key = query.get("publickey", [""])[0]

        return ParsedNode(
            raw_uri=uri,
            protocol="wireguard",
            address=address,
            port=port,
            uuid_or_password=private_key,
            reality_pbk=public_key,
            remark=remark,
            extra_params={k: v[0] for k, v in query.items()},
        )
    except Exception:
        return None


def serialize_uri(node: ParsedNode, new_remark: str | None = None) -> str:
    """
    Serialize a ParsedNode back into its canonical URI share link.
    If new_remark is provided, rewrites the node remark safely.
    """
    remark = new_remark if new_remark is not None else node.remark
    encoded_remark = urllib.parse.quote(remark)

    if node.protocol == "vmess":
        vmess_dict = {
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
        json_bytes = json.dumps(vmess_dict, separators=(",", ":")).encode("utf-8")
        return f"vmess://{safe_b64encode(json_bytes)}"

    if node.protocol == "vless":
        query_params: dict[str, str] = {
            "type": node.transport_network or "tcp",
            "security": node.security or "none",
        }
        if node.sni:
            query_params["sni"] = node.sni
        if node.host and node.host != node.sni:
            query_params["host"] = node.host

        if node.transport_network == "grpc" and node.path_or_service_name:
            query_params["serviceName"] = node.path_or_service_name
        elif node.path_or_service_name:
            query_params["path"] = node.path_or_service_name

        if node.reality_pbk:
            query_params["pbk"] = node.reality_pbk
        if node.reality_sid:
            query_params["sid"] = node.reality_sid
        if node.reality_fp:
            query_params["fp"] = node.reality_fp
        if node.reality_spx:
            query_params["spx"] = node.reality_spx
        if node.flow:
            query_params["flow"] = node.flow
        if node.alpn:
            query_params["alpn"] = node.alpn
        if node.header_type and node.header_type != "none":
            query_params["headerType"] = node.header_type

        addr_str = f"[{node.address}]" if ":" in node.address and not node.address.startswith("[") else node.address
        return f"vless://{node.uuid_or_password}@{addr_str}:{node.port}?{urllib.parse.urlencode(query_params)}#{encoded_remark}"

    if node.protocol == "trojan":
        query_params = {
            "type": node.transport_network or "tcp",
            "security": node.security or "tls",
        }
        if node.sni:
            query_params["sni"] = node.sni
        if node.host:
            query_params["host"] = node.host
        if node.transport_network == "grpc" and node.path_or_service_name:
            query_params["serviceName"] = node.path_or_service_name
        elif node.path_or_service_name:
            query_params["path"] = node.path_or_service_name
        if node.alpn:
            query_params["alpn"] = node.alpn
        if node.reality_fp:
            query_params["fp"] = node.reality_fp

        addr_str = f"[{node.address}]" if ":" in node.address and not node.address.startswith("[") else node.address
        return f"trojan://{node.uuid_or_password}@{addr_str}:{node.port}?{urllib.parse.urlencode(query_params)}#{encoded_remark}"

    if node.protocol in ("ss", "shadowsocks"):
        userinfo = f"{node.method}:{node.uuid_or_password}"
        encoded_userinfo = safe_b64encode(userinfo.encode("utf-8"))
        addr_str = f"[{node.address}]" if ":" in node.address and not node.address.startswith("[") else node.address
        return f"ss://{encoded_userinfo}@{addr_str}:{node.port}#{encoded_remark}"

    if node.protocol == "socks":
        addr_str = f"[{node.address}]" if ":" in node.address and not node.address.startswith("[") else node.address
        if node.uuid_or_password:
            return f"socks://{node.uuid_or_password}@{addr_str}:{node.port}#{encoded_remark}"
        return f"socks://{addr_str}:{node.port}#{encoded_remark}"

    if node.protocol == "wireguard":
        params = dict(node.extra_params)
        if node.reality_pbk:
            params["publickey"] = node.reality_pbk
        q_str = urllib.parse.urlencode(params)
        addr_str = f"[{node.address}]" if ":" in node.address and not node.address.startswith("[") else node.address
        return f"wireguard://{node.uuid_or_password}@{addr_str}:{node.port}?{q_str}#{encoded_remark}"

    return node.raw_uri


def extract_uris_from_text(content: str) -> list[str]:
    """
    Extract proxy URIs from raw text or Base64 subscription payloads.
    Handles multiline strings, base64 blobs, and inline text links.
    """
    target = content.strip()
    if not target:
        return []

    # If the content does not contain common proxy schemes directly, try base64 decoding
    if not any(proto in target for proto in ("vmess://", "vless://", "trojan://", "ss://", "socks://", "wireguard://")):
        try:
            decoded = safe_b64decode(target).decode("utf-8", errors="ignore")
            if any(proto in decoded for proto in ("vmess://", "vless://", "trojan://", "ss://", "socks://", "wireguard://")):
                target = decoded
        except Exception:
            pass

    uris: list[str] = []
    seen: set[str] = set()

    for line in target.splitlines():
        clean_line = line.strip()
        if not clean_line or clean_line.startswith("#"):
            continue

        if any(clean_line.lower().startswith(p) for p in ("vmess://", "vless://", "trojan://", "ss://", "socks://", "wireguard://")):
            if clean_line not in seen:
                seen.add(clean_line)
                uris.append(clean_line)

    if not uris:
        for match in URI_REGEX.finditer(target):
            uri_str = match.group(1).strip()
            if uri_str not in seen:
                seen.add(uri_str)
                uris.append(uri_str)

    return uris
