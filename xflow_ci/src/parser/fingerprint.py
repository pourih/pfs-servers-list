"""Deterministic node fingerprinting, deduplication keys, and blacklist matching."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import TYPE_CHECKING, Set

if TYPE_CHECKING:
    from src.parser.uri_parser import ParsedNode


def generate_node_id(node: ParsedNode) -> str:
    """
    Generate a canonical deterministic SHA-256 hex digest for a node.
    Normalized tuple elements:
      (protocol, lower(address), port, uuid_or_password, network, security, sni, path_or_service_name, pbk)
    The URI remark / fragment is excluded so that renaming nodes never changes their node_id.
    """
    protocol = (getattr(node, "protocol", "") or "").strip().lower()
    address = (getattr(node, "address", "") or "").strip().lower().strip("[]")
    port = int(getattr(node, "port", 0) or 0)

    uuid_or_pw = (getattr(node, "uuid_or_password", "") or "").strip()
    if protocol in ("vmess", "vless"):
        uuid_or_pw = uuid_or_pw.lower()

    transport = (getattr(node, "transport_network", "") or "tcp").strip().lower()
    security = (getattr(node, "security", "") or "none").strip().lower()
    sni = (getattr(node, "sni", "") or "").strip().lower()
    path_or_svc = (getattr(node, "path_or_service_name", "") or "").strip()
    pbk = (getattr(node, "reality_pbk", "") or "").strip()

    fingerprint_elements = [
        protocol,
        address,
        str(port),
        uuid_or_pw,
        transport,
        security,
        sni,
        path_or_svc,
        pbk,
    ]
    raw_key = "|".join(fingerprint_elements)
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def generate_endpoint_key(node: ParsedNode) -> str:
    """
    Generate strict endpoint deduplication key (address:port).
    Strips IPv6 brackets and normalizes host to lowercase.
    """
    addr = (getattr(node, "address", "") or "").strip().lower().strip("[]")
    port = int(getattr(node, "port", 0) or 0)
    return f"{addr}:{port}"


class BlacklistMatcher:
    """Loads and checks nodes against a persistent blacklist file."""

    def __init__(self, blacklist_path: Path | str | None = None) -> None:
        self.blocked_items: Set[str] = set()
        if blacklist_path is not None:
            self.load(blacklist_path)

    def load(self, path: Path | str) -> None:
        """Load blacklist items from file (ignoring empty lines and inline comments)."""
        p = Path(path)
        if not p.is_file():
            return

        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                clean = line.split("#", 1)[0].strip().lower()
                if not clean:
                    continue
                # Normalize bracketed addresses or full URLs
                self.blocked_items.add(clean.strip("[]"))

    def is_blacklisted(self, node: ParsedNode) -> bool:
        """Check if a node matches any blacklist entry by node_id, address, endpoint_key, or raw_uri."""
        if not self.blocked_items:
            return False

        node_id = (getattr(node, "node_id", "") or "").lower()
        if node_id in self.blocked_items:
            return True

        address = (getattr(node, "address", "") or "").strip().lower().strip("[]")
        if address in self.blocked_items:
            return True

        endpoint = generate_endpoint_key(node)
        if endpoint in self.blocked_items:
            return True

        raw_uri = (getattr(node, "raw_uri", "") or "").strip().lower()
        if raw_uri in self.blocked_items:
            return True

        return False


def append_to_blacklist(
    blacklist_path: Path | str,
    node: ParsedNode,
    reason: str = "",
    db: Any = None,
) -> None:
    """
    Append a blacklisted node's server address and node_id to the blacklist file with a reason comment.
    Also marks the node as dead/blacklisted in the database if db is provided.
    """
    p = Path(blacklist_path)
    p.parent.mkdir(parents=True, exist_ok=True)

    entries_to_add: list[str] = []
    comment = f"  # {reason}" if reason else ""

    addr = (getattr(node, "address", "") or "").strip()
    if addr and addr.lower() not in ("127.0.0.1", "localhost", "0.0.0.0"):
        entries_to_add.append(f"{addr}{comment}")

    node_id = (getattr(node, "node_id", "") or "").strip()
    if node_id:
        entries_to_add.append(f"{node_id}{comment}")

    existing: set[str] = set()
    if p.is_file():
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                raw = line.split("#", 1)[0].strip().lower()
                if raw:
                    existing.add(raw.strip("[]"))

    new_lines: list[str] = []
    for entry in entries_to_add:
        key = entry.split("#", 1)[0].strip().lower().strip("[]")
        if key not in existing:
            new_lines.append(f"{entry}\n")
            existing.add(key)

    if new_lines:
        with open(p, "a", encoding="utf-8", newline="\n") as f:
            f.writelines(new_lines)

    if db and node_id:
        try:
            with db._get_connection() as conn:
                conn.execute(
                    "UPDATE nodes SET is_dead = 1 WHERE node_id = ?",
                    (node_id,),
                )
        except Exception:
            pass
