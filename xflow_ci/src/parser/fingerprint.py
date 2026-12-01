"""Deterministic node fingerprinting, deduplication keys, and blacklist matching."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import TYPE_CHECKING, Any, Set

if TYPE_CHECKING:
    from src.parser.uri_parser import ParsedNode


def _attr_str(
    node: Any,
    name: str,
    default: str = "",
    lower: bool = False,
    strip_brackets: bool = False,
) -> str:
    """Safely extract and normalize a string attribute from a node object."""
    val = (getattr(node, name, "") or default).strip()
    if lower:
        val = val.lower()
    return val.strip("[]") if strip_brackets else val


def generate_node_id(node: ParsedNode) -> str:
    """
    Generate a canonical deterministic SHA-256 hex digest for a node.
    Normalized tuple elements:
      (protocol, lower(address), port, uuid_or_password, network, security, sni, path_or_service_name, pbk)
    The URI remark / fragment is excluded so that renaming nodes never changes their node_id.
    """
    protocol = _attr_str(node, "protocol", lower=True)
    uuid_or_pw = _attr_str(node, "uuid_or_password", lower=(protocol in ("vmess", "vless")))

    fingerprint_elements = [
        protocol,
        _attr_str(node, "address", lower=True, strip_brackets=True),
        str(int(getattr(node, "port", 0) or 0)),
        uuid_or_pw,
        _attr_str(node, "transport_network", "tcp", lower=True),
        _attr_str(node, "security", "none", lower=True),
        _attr_str(node, "sni", lower=True),
        _attr_str(node, "path_or_service_name"),
        _attr_str(node, "reality_pbk"),
    ]
    raw_key = "|".join(fingerprint_elements)
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def generate_endpoint_key(node: ParsedNode) -> str:
    """
    Generate strict endpoint deduplication key (address:port).
    Strips IPv6 brackets and normalizes host to lowercase.
    """
    addr = _attr_str(node, "address", lower=True, strip_brackets=True)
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

        candidates = (
            _attr_str(node, "node_id", lower=True),
            _attr_str(node, "address", lower=True, strip_brackets=True),
            generate_endpoint_key(node),
            _attr_str(node, "raw_uri", lower=True),
        )
        return any(item in self.blocked_items for item in candidates)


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

    addr = _attr_str(node, "address")
    if addr and addr.lower() not in ("127.0.0.1", "localhost", "0.0.0.0"):
        entries_to_add.append(f"{addr}{comment}")

    node_id = _attr_str(node, "node_id")
    if node_id:
        entries_to_add.append(f"{node_id}{comment}")

    existing = BlacklistMatcher(p).blocked_items if p.is_file() else set()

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
