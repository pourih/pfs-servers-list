"""Proxy URI parsing, fingerprinting, and deduplication modules."""
from src.parser.fingerprint import BlacklistMatcher, append_to_blacklist, generate_endpoint_key, generate_node_id
from src.parser.uri_parser import (
    ParsedNode,
    extract_uris_from_text,
    parse_uri,
    serialize_uri,
)

__all__ = [
    "ParsedNode",
    "parse_uri",
    "serialize_uri",
    "extract_uris_from_text",
    "generate_node_id",
    "generate_endpoint_key",
    "BlacklistMatcher",
    "append_to_blacklist",
]
