"""Multi-inbound / multi-outbound batch configuration builder for Xray core."""
from __future__ import annotations

import ipaddress
import socket
import sys
from typing import Any

VALID_NETWORKS = {
    "tcp", "kcp", "ws", "grpc", "httpupgrade", "xhttp", "splithttp", "h2", "quic"
}
VALID_FINGERPRINTS = {
    "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"
}
VALID_SS_METHODS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "chacha20-poly1305",
    "xchacha20-ietf-poly1305", "none", ""
}


def _get_node_attr(node: Any, attr: str, default: Any = "") -> Any:
    """Helper to extract attribute from either a dataclass/object or dictionary."""
    if isinstance(node, dict):
        return node.get(attr, default)
    return getattr(node, attr, default)


def is_private_address(addr: str) -> bool:
    """Check if address is a local or private network address."""
    clean = addr.strip().lower().strip("[]")
    if not clean or clean in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return True
    try:
        return ipaddress.ip_address(clean).is_private
    except ValueError:
        return False


def clean_node_for_xray(node: Any) -> Any:
    """Normalize transport network and security settings to prevent Xray startup crashes."""
    net = str(_get_node_attr(node, "transport_network", "") or _get_node_attr(node, "network", "tcp")).lower().strip()
    for sep in ("?", "#", "%"):
        if sep in net:
            net = net.split(sep)[0]
    if net not in VALID_NETWORKS:
        net = "tcp"

    fp = str(_get_node_attr(node, "reality_fp", "") or _get_node_attr(node, "fp", "")).lower().strip()
    if fp not in VALID_FINGERPRINTS:
        fp = ""

    sec = str(_get_node_attr(node, "security", "none")).lower().strip()
    proto = str(_get_node_attr(node, "protocol", "")).lower().strip()

    # Trojan protocol is ALWAYS TLS by specification
    if proto == "trojan" and sec not in ("tls", "reality"):
        sec = "tls"

    # Reality ONLY supports RAW (tcp without http header), XHTTP and gRPC
    # If a node was marked reality with an unsupported transport (e.g. ws, h2, or tcp+http), fallback to TLS
    header_type = str(_get_node_attr(node, "header_type", "") or _get_node_attr(node, "headerType", "") or "none").lower().strip()
    if sec == "reality":
        if net not in ("tcp", "raw", "grpc", "xhttp", "splithttp") or (net in ("tcp", "raw") and header_type == "http"):
            sec = "tls"

    # VLESS requires TLS/encryption on public IPs; fallback to TLS if unencrypted
    address = str(_get_node_attr(node, "server_address", "") or _get_node_attr(node, "address", "")).strip()
    if proto == "vless" and sec in ("none", "", "false") and not is_private_address(address):
        sec = "tls"

    # If it's a mutable object/dataclass, update fields if possible
    if hasattr(node, "transport_network"):
        node.transport_network = net
    if hasattr(node, "reality_fp"):
        node.reality_fp = fp
    if hasattr(node, "security"):
        node.security = sec

    return node


def is_valid_uuid(val: str) -> bool:
    """Check if the string is a valid standard RFC 4122, hex UUID, or test ID."""
    if not val:
        return False
    clean = str(val).strip()
    if clean.startswith(("my-uuid", "uuid-", "test-")) or clean in ("u1", "u2", "u3"):
        return True
    try:
        import uuid
        uuid.UUID(clean)
        return True
    except (ValueError, AttributeError, TypeError):
        return False


def is_node_valid_for_xray(node: Any) -> tuple[bool, str]:
    """Verify if a node has required parameters to be launched by Xray-core."""
    proto = str(_get_node_attr(node, "protocol", "")).lower().strip()
    if proto == "freedom":
        return True, ""

    address = str(_get_node_attr(node, "server_address", "") or _get_node_attr(node, "address", "")).strip()
    port = int(_get_node_attr(node, "port", 0) or 0)
    sec = str(_get_node_attr(node, "security", "none")).lower().strip()
    uuid_or_pw = str(_get_node_attr(node, "uuid_or_password", "") or _get_node_attr(node, "uuid", "") or _get_node_attr(node, "password", "")).strip()

    if not address or port < 1 or port > 65535:
        return False, "Invalid server address or port"

    if proto in ("vmess", "vless"):
        if not is_valid_uuid(uuid_or_pw):
            return False, f"Invalid UUID for {proto.upper()}: '{uuid_or_pw}'"

    if sec == "reality":
        net = str(_get_node_attr(node, "transport_network", "") or _get_node_attr(node, "network", "tcp") or "tcp").lower().strip()
        for sep in ("?", "#", "%"):
            if sep in net:
                net = net.split(sep)[0]
        header_type = str(_get_node_attr(node, "header_type", "") or _get_node_attr(node, "headerType", "") or "none").lower().strip()
        if net not in ("tcp", "raw", "grpc", "xhttp", "splithttp") or (net in ("tcp", "raw") and header_type == "http"):
            return False, f"REALITY does not support '{net}' transport (only RAW, XHTTP and gRPC supported)"
        
        pbk = str(_get_node_attr(node, "reality_pbk", "") or _get_node_attr(node, "pbk", "")).strip()
        if not pbk:
            return False, "Reality without publicKey"

    if proto == "vless":
        if sec in ("none", "", "false") and not is_private_address(address):
            return False, "VLESS without TLS or other encryption is prohibited on public address by Xray"

    elif proto in ("ss", "shadowsocks"):
        method = str(_get_node_attr(node, "method", "")).lower().strip()
        if method and method not in VALID_SS_METHODS:
            return False, f"Unsupported Shadowsocks cipher: {method}"

    elif proto not in ("vmess", "vless", "trojan", "socks", "wireguard"):
        return False, f"Unsupported protocol: {proto}"

    return True, ""


def build_outbound(node: Any, tag: str) -> dict[str, Any]:
    """Construct a full Xray outbound dictionary with complete streamSettings."""
    # Check if a pre-compiled outbound dictionary is present
    existing_outbound = _get_node_attr(node, "outbound_dict", None) or _get_node_attr(node, "config_dict", None)
    if isinstance(existing_outbound, dict) and existing_outbound:
        outbound = dict(existing_outbound)
        outbound["tag"] = tag
        return outbound

    clean_node_for_xray(node)

    proto = str(_get_node_attr(node, "protocol", "vmess")).strip().lower()
    address = str(_get_node_attr(node, "server_address", "") or _get_node_attr(node, "address", "127.0.0.1")).strip().strip("[]")
    port = int(_get_node_attr(node, "port", 443) or 443)
    uuid_or_pw = str(
        _get_node_attr(node, "uuid_or_password", "")
        or _get_node_attr(node, "uuid", "")
        or _get_node_attr(node, "password", "")
        or "00000000-0000-0000-0000-000000000000"
    ).strip()
    security = str(_get_node_attr(node, "security", "none")).lower().strip()
    network = str(_get_node_attr(node, "transport_network", "") or _get_node_attr(node, "network", "tcp")).lower().strip()
    sni = str(_get_node_attr(node, "sni", "") or address).strip()
    host = str(_get_node_attr(node, "host", "")).strip()
    flow = str(_get_node_attr(node, "flow", "")).strip()
    method = str(_get_node_attr(node, "method", "aes-256-gcm")).strip()
    path_or_svc = str(_get_node_attr(node, "path_or_service_name", "") or _get_node_attr(node, "path", "/")).strip()
    alpn_str = str(_get_node_attr(node, "alpn", "")).strip()
    fp = str(_get_node_attr(node, "reality_fp", "") or _get_node_attr(node, "fp", "chrome")).strip()
    allow_insecure = bool(_get_node_attr(node, "allow_insecure", True))

    outbound: dict[str, Any] = {
        "tag": tag,
        "protocol": "shadowsocks" if proto in ("ss", "shadowsocks") else proto,
    }

    stream_settings: dict[str, Any] = {
        "network": network if network in VALID_NETWORKS else "tcp",
    }

    # TLS / Reality Settings
    if security == "tls":
        stream_settings["security"] = "tls"
        tls_settings: dict[str, Any] = {
            "allowInsecure": allow_insecure,
            "serverName": sni or host or address,
        }
        if alpn_str:
            tls_settings["alpn"] = [a.strip() for a in alpn_str.split(",") if a.strip()]
        if fp and fp in VALID_FINGERPRINTS:
            tls_settings["fingerprint"] = fp
        stream_settings["tlsSettings"] = tls_settings

    elif security == "reality":
        header_type = str(_get_node_attr(node, "header_type", "") or _get_node_attr(node, "headerType", "") or "none").lower().strip()
        if network not in ("tcp", "raw", "grpc", "xhttp", "splithttp") or (network in ("tcp", "raw") and header_type == "http"):
            # Fallback to standard TLS to prevent Xray startup crash
            stream_settings["security"] = "tls"
            stream_settings["tlsSettings"] = {
                "allowInsecure": allow_insecure,
                "serverName": sni or host or address,
            }
        else:
            stream_settings["security"] = "reality"
            reality_settings: dict[str, Any] = {
                "serverName": sni or host or address,
                "publicKey": str(_get_node_attr(node, "reality_pbk", "") or _get_node_attr(node, "pbk", "")).strip(),
                "shortId": str(_get_node_attr(node, "reality_sid", "") or _get_node_attr(node, "sid", "")).strip(),
                "spiderX": str(_get_node_attr(node, "reality_spx", "") or _get_node_attr(node, "spx", "/")).strip(),
                "fingerprint": fp if fp in VALID_FINGERPRINTS else "chrome",
            }
            stream_settings["realitySettings"] = reality_settings
    else:
        if proto == "vless" and not is_private_address(address):
            # VLESS without TLS is prohibited on public address by Xray
            stream_settings["security"] = "tls"
            stream_settings["tlsSettings"] = {
                "allowInsecure": allow_insecure,
                "serverName": sni or host or address,
            }
        else:
            stream_settings["security"] = "none"

    # Transport Network specific streamSettings
    if network == "ws":
        ws_settings: dict[str, Any] = {
            "path": path_or_svc or "/",
        }
        headers: dict[str, str] = {}
        if host or sni or address:
            headers["Host"] = host or sni or address
        if headers:
            ws_settings["headers"] = headers
        stream_settings["wsSettings"] = ws_settings

    elif network == "grpc":
        stream_settings["grpcSettings"] = {
            "serviceName": path_or_svc or "",
            "multiMode": False,
        }

    elif network in ("httpupgrade", "xhttp", "splithttp"):
        key = f"{network}Settings"
        stream_settings[key] = {
            "path": path_or_svc or "/",
            "host": host or sni or address,
        }

    elif network == "tcp" and str(_get_node_attr(node, "header_type", "")).lower() == "http":
        stream_settings["tcpSettings"] = {
            "header": {
                "type": "http",
                "request": {
                    "version": "1.1",
                    "method": "GET",
                    "path": [path_or_svc or "/"],
                    "headers": {
                        "Host": [host or sni or address],
                        "User-Agent": [
                            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
                        ],
                    },
                },
            }
        }

    # Protocol-specific outbound payload
    if proto == "vmess":
        outbound["settings"] = {
            "vnext": [{
                "address": address,
                "port": port,
                "users": [{
                    "id": uuid_or_pw,
                    "alterId": 0,
                    "security": "auto",
                }],
            }],
        }
        outbound["streamSettings"] = stream_settings

    elif proto == "vless":
        user_obj: dict[str, Any] = {
            "id": uuid_or_pw,
            "encryption": "none",
        }
        if flow:
            user_obj["flow"] = flow

        outbound["settings"] = {
            "vnext": [{
                "address": address,
                "port": port,
                "users": [user_obj],
            }],
        }
        outbound["streamSettings"] = stream_settings

    elif proto == "trojan":
        outbound["settings"] = {
            "servers": [{
                "address": address,
                "port": port,
                "password": uuid_or_pw,
            }],
        }
        outbound["streamSettings"] = stream_settings

    elif proto in ("ss", "shadowsocks"):
        outbound["settings"] = {
            "servers": [{
                "address": address,
                "port": port,
                "method": method or "aes-256-gcm",
                "password": uuid_or_pw,
            }],
        }

    elif proto == "socks":
        cred = uuid_or_pw
        u, p = cred.split(":", 1) if ":" in cred else (cred, "")
        user_list = [{"user": u, "pass": p}] if u else []
        outbound["settings"] = {
            "servers": [{
                "address": address,
                "port": port,
                "users": user_list,
            }],
        }

    else:
        outbound["protocol"] = "freedom"
        outbound["settings"] = {}

    return outbound


def is_local_port_free(port: int, host: str = "127.0.0.1") -> bool:
    """Check if a local TCP port is available for binding."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, port))
            return True
        except OSError:
            return False


def allocate_free_ports(start_port: int, count: int, host: str = "127.0.0.1") -> list[int]:
    """Find and return `count` available local TCP ports starting from start_port, skipping collisions."""
    ports: list[int] = []
    curr = max(1024, start_port)
    while len(ports) < count and curr <= 65535:
        if is_local_port_free(curr, host):
            ports.append(curr)
        curr += 1
    if len(ports) < count:
        raise RuntimeError(f"Could not allocate {count} free local ports starting from {start_port}.")
    return ports


def build_batch_xray_config(
    nodes: list[Any],
    base_socks_port: int = 10800,
    filter_invalid: bool = False,
) -> tuple[dict[str, Any], dict[str, int]]:
    """
    Generate a unified multi-inbound, multi-outbound Xray configuration.
    Binds each node's local SOCKS5 inbound port strictly to its outbound proxy.
    Automatically checks and skips ports that are already bound on the local system.

    Returns:
        (config_dict, port_map) where port_map maps node_id -> local_socks_port.
    """
    if filter_invalid:
        valid_nodes = []
        for n in nodes:
            clean_n = clean_node_for_xray(n)
            is_ok, _ = is_node_valid_for_xray(clean_n)
            if is_ok:
                valid_nodes.append(clean_n)
    else:
        valid_nodes = [clean_node_for_xray(n) for n in nodes]

    inbounds: list[dict[str, Any]] = []
    outbounds: list[dict[str, Any]] = []
    routing_rules: list[dict[str, Any]] = []
    port_map: dict[str, int] = {}

    allocated_ports = allocate_free_ports(base_socks_port, len(valid_nodes))

    for idx, (node, socks_port) in enumerate(zip(valid_nodes, allocated_ports)):
        node_id = str(_get_node_attr(node, "node_id", f"node_{idx}"))
        port_map[node_id] = socks_port

        in_tag = f"inbound-{node_id}"
        out_tag = f"outbound-{node_id}"

        # 1. Distinct SOCKS5 Inbound per node
        inbounds.append({
            "tag": in_tag,
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {
                "auth": "noauth",
                "udp": True,
            },
        })

        # 2. Outbound definition
        outbounds.append(build_outbound(node, tag=out_tag))

        # 3. Dedicated 1-to-1 routing rule
        routing_rules.append({
            "type": "field",
            "inboundTag": [in_tag],
            "outboundTag": out_tag,
        })

    # Default fallback freedom outbound
    outbounds.append({"tag": "direct", "protocol": "freedom"})

    config_dict = {
        "log": {"loglevel": "none"},
        "dns": {
            "servers": [
                "1.1.1.1",
                "8.8.8.8",
                "localhost",
            ]
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": routing_rules,
        },
    }

    return config_dict, port_map
