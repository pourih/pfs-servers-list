from __future__ import annotations

import base64
import csv
import gzip
import io
import ipaddress
import json
import os
import re
import socket
import time
import urllib.parse
import urllib.request
from bisect import bisect_right
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

import yaml

# ==============================================================================
# Regex helpers
# ==============================================================================

_REMARK_WARN_RE = re.compile(r"\s*⚠️\[[^\]]*\]\s*")
_STARS_RE = re.compile(r"(\d+)\s*[×xX]\s*★")
_IPV4_CIDR_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?$")
_IPV6_CIDR_RE = re.compile(r"^[0-9a-fA-F:]+(?:/\d{1,3})?$")

DEFAULT_FEEDS: dict[str, str] = {
    "spamhaus_drop_v4": "https://www.spamhaus.org/drop/drop_v4.json",
    "spamhaus_drop_v6": "https://www.spamhaus.org/drop/drop_v6.json",
    "spamhaus_asndrop": "https://www.spamhaus.org/drop/asndrop.json",
    "iptoasn_combined": "https://iptoasn.com/data/ip2asn-combined.tsv.gz",
    "sapics_country_v4": "https://raw.githubusercontent.com/sapics/ip-location-db/main/geolite2-country/geolite2-country-ipv4.csv",
    "sapics_country_v6": "https://raw.githubusercontent.com/sapics/ip-location-db/main/geolite2-country/geolite2-country-ipv6.csv",
    "firehol_level1": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
    "firehol_level2": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset",
    "firehol_proxies": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_proxies.netset",
    "abuseipdb_s100_30d": "https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-30d.ipv4",
}

DEFAULT_BLACKLIST_HARD_REASONS: tuple[str, ...] = (
    "spamhaus_drop",
    "spamhaus_asndrop",
    "firehol_level1",
    "firehol_level2",
    "abuseipdb_s100_30d",
    "blocked_asn",
    "blocked_country",
)


# ==============================================================================
# Data structures
# ==============================================================================

@dataclass(slots=True)
class HygieneRules:
    cache_dir: str = ".cache/hygiene"
    cache_ttl_hours: float = 24.0
    feeds: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_FEEDS))

    drop_domains: bool = False
    drop_grpc: bool = False
    drop_bare_ip_tls: bool = False
    drop_nonstandard_ports: bool = False
    drop_proxy_lists: bool = False
    drop_unverified: bool = False

    blocked_countries: frozenset[str] = field(default_factory=frozenset)
    allowed_ports: frozenset[int] = field(default_factory=lambda: frozenset({443, 8443}))

    max_per_country_provider: int = 0
    max_per_asn_city: int = 1
    max_per_asn_global: int = 4
    max_per_credential_cluster: int = 4

    blacklist_hard_reasons: tuple[str, ...] = DEFAULT_BLACKLIST_HARD_REASONS

    denylisted_tlds: frozenset[str] = field(default_factory=frozenset)
    denylisted_domain_suffixes: tuple[str, ...] = field(default_factory=tuple)
    blocked_asns: frozenset[int] = field(default_factory=frozenset)
    blocked_provider_substrings: tuple[str, ...] = field(default_factory=tuple)
    proxy_heavy_asns: frozenset[int] = field(default_factory=frozenset)
    proxy_heavy_cidrs: tuple[str, ...] = field(default_factory=tuple)


class IntervalSet:
    """Fast merged-interval lookup for IPv4 or IPv6 integer ranges."""

    __slots__ = ("_starts", "_ends", "_values", "count")

    def __init__(self, ranges: list[tuple[int, int, Any]] | None = None) -> None:
        self._starts: list[int] = []
        self._ends: list[int] = []
        self._values: list[Any] = []
        self.count: int = 0
        if ranges:
            ranges.sort(key=lambda r: (r[0], r[1]))
            merged: list[tuple[int, int, Any]] = []
            for start, end, val in ranges:
                if merged and start <= merged[-1][1] + 1 and merged[-1][2] == val:
                    prev_s, prev_e, prev_v = merged[-1]
                    if end > prev_e:
                        merged[-1] = (prev_s, end, prev_v)
                elif merged and start <= merged[-1][1]:
                    prev_s, prev_e, prev_v = merged[-1]
                    if end > prev_e:
                        merged.append((prev_e + 1, end, val))
                else:
                    merged.append((start, end, val))
            for s, e, v in merged:
                self._starts.append(s)
                self._ends.append(e)
                self._values.append(v)
            self.count = len(merged)

    def lookup(self, ip_int: int) -> Any | None:
        idx = bisect_right(self._starts, ip_int) - 1
        if idx >= 0 and ip_int <= self._ends[idx]:
            return self._values[idx]
        return None

    def contains(self, ip_int: int) -> bool:
        return self.lookup(ip_int) is not None


class DualStackCIDRSet:
    __slots__ = ("v4", "v6", "count")

    def __init__(
        self,
        v4_ranges: list[tuple[int, int, Any]] | None = None,
        v6_ranges: list[tuple[int, int, Any]] | None = None,
    ) -> None:
        self.v4 = IntervalSet(v4_ranges)
        self.v6 = IntervalSet(v6_ranges)
        self.count = self.v4.count + self.v6.count

    def contains(self, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if ip_obj.version == 4:
            return self.v4.contains(int(ip_obj))
        return self.v6.contains(int(ip_obj))

    def lookup(self, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Any | None:
        if ip_obj.version == 4:
            return self.v4.lookup(int(ip_obj))
        return self.v6.lookup(int(ip_obj))


@dataclass
class ThreatIntel:
    spamhaus_drop: DualStackCIDRSet = field(default_factory=DualStackCIDRSet)
    spamhaus_asndrop: set[int] = field(default_factory=set)
    iptoasn: DualStackCIDRSet = field(default_factory=DualStackCIDRSet)
    sapics_country: DualStackCIDRSet = field(default_factory=DualStackCIDRSet)
    firehol_level1: DualStackCIDRSet = field(default_factory=DualStackCIDRSet)
    firehol_level2: DualStackCIDRSet = field(default_factory=DualStackCIDRSet)
    firehol_proxies: DualStackCIDRSet = field(default_factory=DualStackCIDRSet)
    abuseipdb_s100_30d: DualStackCIDRSet = field(default_factory=DualStackCIDRSet)
    proxy_heavy_cidrs: DualStackCIDRSet = field(default_factory=DualStackCIDRSet)
    feed_status: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class ExitMetadata:
    exit_ip: str = ""
    exit_country: str = ""
    exit_city: str = ""
    exit_asn: int | None = None
    exit_provider: str = ""


@dataclass
class HygieneStats:
    input_count: int = 0
    output_count: int = 0
    hard_dropped_count: int = 0
    cap_pruned_count: int = 0
    warned_count: int = 0
    blacklist_added_count: int = 0
    hard_drop_reasons: dict[str, int] = field(default_factory=dict)
    warning_tag_counts: dict[str, int] = field(default_factory=dict)
    feed_status: dict[str, str] = field(default_factory=dict)
    log_lines: list[str] = field(default_factory=list)


@dataclass(slots=True)
class ParsedNode:
    orig_idx: int
    uri: str
    scheme: str
    host: str
    port: int | None
    remark: str
    stars: int
    transport: str
    security: str
    sni: str
    cred_id: str
    warnings: set[str] = field(default_factory=set)
    exit_ip: str = ""
    exit_cc: str = ""
    exit_city: str = ""
    exit_asn: int | None = None
    exit_provider: str = ""
    exit_cluster_key: str = ""
    credential_cluster_key: str = ""


# ==============================================================================
# Rules & feed loaders
# ==============================================================================

def load_hygiene_rules(rules_path: str | Path) -> HygieneRules:
    path = Path(rules_path)
    if not path.is_file():
        return HygieneRules()
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    cache = raw.get("cache") or {}
    feeds_raw = raw.get("feeds") or {}
    toggles = raw.get("toggles") or {}

    feeds = dict(DEFAULT_FEEDS)
    for k, v in feeds_raw.items():
        if v:
            feeds[str(k).strip()] = str(v).strip()

    blocked_countries = frozenset(
        str(c).strip().upper() for c in (raw.get("blocked_countries") or []) if str(c).strip()
    )
    allowed_ports = frozenset(
        int(p) for p in (raw.get("allowed_ports") or [443, 8443]) if str(p).strip().isdigit()
    )
    denylisted_tlds = frozenset(
        str(t).strip().lower().lstrip(".") for t in (raw.get("denylisted_tlds") or []) if str(t).strip()
    )
    denylisted_domain_suffixes = tuple(
        str(s).strip().lower().lstrip(".")
        for s in (raw.get("denylisted_domain_suffixes") or [])
        if str(s).strip()
    )
    blocked_asns = frozenset(
        int(a) for a in (raw.get("blocked_asns") or []) if str(a).strip().isdigit()
    )
    blocked_provider_substrings = tuple(
        str(s).strip().lower()
        for s in (raw.get("blocked_provider_substrings") or [])
        if str(s).strip()
    )
    proxy_heavy_asns = frozenset(
        int(a) for a in (raw.get("proxy_heavy_asns") or []) if str(a).strip().isdigit()
    )
    proxy_heavy_cidrs = tuple(
        str(c).strip() for c in (raw.get("proxy_heavy_cidrs") or []) if str(c).strip()
    )
    blacklist_hard_reasons = tuple(
        str(r).strip().lower()
        for r in (raw.get("blacklist_hard_reasons") or DEFAULT_BLACKLIST_HARD_REASONS)
        if str(r).strip()
    )

    return HygieneRules(
        cache_dir=str(cache.get("dir", ".cache/hygiene")),
        cache_ttl_hours=float(cache.get("ttl_hours", 24.0)),
        feeds=feeds,
        drop_domains=bool(toggles.get("drop_domains", False)),
        drop_grpc=bool(toggles.get("drop_grpc", False)),
        drop_bare_ip_tls=bool(toggles.get("drop_bare_ip_tls", False)),
        drop_nonstandard_ports=bool(toggles.get("drop_nonstandard_ports", False)),
        drop_proxy_lists=bool(toggles.get("drop_proxy_lists", False)),
        drop_unverified=bool(toggles.get("drop_unverified", False)),
        blocked_countries=blocked_countries,
        allowed_ports=allowed_ports,
        max_per_country_provider=max(0, int(raw.get("max_per_country_provider", 0))),
        max_per_asn_city=max(0, int(raw.get("max_per_asn_city", 1))),
        max_per_asn_global=max(0, int(raw.get("max_per_asn_global", 4))),
        max_per_credential_cluster=max(0, int(raw.get("max_per_credential_cluster", 4))),
        blacklist_hard_reasons=blacklist_hard_reasons,
        denylisted_tlds=denylisted_tlds,
        denylisted_domain_suffixes=denylisted_domain_suffixes,
        blocked_asns=blocked_asns,
        blocked_provider_substrings=blocked_provider_substrings,
        proxy_heavy_asns=proxy_heavy_asns,
        proxy_heavy_cidrs=proxy_heavy_cidrs,
    )


def _download_feed(
    url: str,
    dest: Path,
    ttl_hours: float,
    timeout: int = 30,
) -> tuple[bool, str]:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file():
        age_hours = (time.time() - dest.stat().st_mtime) / 3600.0
        if age_hours < ttl_hours and dest.stat().st_size > 0:
            return True, "cached"

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "xflow-hygiene/2.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read()
        if data:
            tmp = dest.with_suffix(dest.suffix + ".tmp")
            tmp.write_bytes(data)
            tmp.replace(dest)
            return True, "downloaded"
    except Exception as exc:
        if dest.is_file() and dest.stat().st_size > 0:
            return True, f"stale_cache ({type(exc).__name__})"
        return False, f"unavailable ({type(exc).__name__})"
    return False, "empty"


def _add_cidr_range(
    v4_ranges: list[tuple[int, int, Any]],
    v6_ranges: list[tuple[int, int, Any]],
    cidr_str: str,
    val: Any = True,
) -> None:
    s = cidr_str.strip()
    if not s or s.startswith("#") or s.startswith(";"):
        return
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        return
    if net.version == 4:
        v4_ranges.append((int(net.network_address), int(net.broadcast_address), val))
    else:
        v6_ranges.append((int(net.network_address), int(net.broadcast_address), val))


def _load_netset_file(path: Path) -> DualStackCIDRSet:
    if not path.is_file():
        return DualStackCIDRSet()
    v4: list[tuple[int, int, Any]] = []
    v6: list[tuple[int, int, Any]] = []
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                token = line.split("#", 1)[0].split(";", 1)[0].strip()
                if not token:
                    continue
                if _IPV4_CIDR_RE.match(token) or _IPV6_CIDR_RE.match(token):
                    _add_cidr_range(v4, v6, token, True)
    except OSError:
        return DualStackCIDRSet()
    return DualStackCIDRSet(v4, v6)


def _load_spamhaus_drop_json(paths: Sequence[Path]) -> DualStackCIDRSet:
    v4: list[tuple[int, int, Any]] = []
    v6: list[tuple[int, int, Any]] = []
    for path in paths:
        if not path.is_file():
            continue
        try:
            with path.open("r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    cidr = obj.get("cidr")
                    if cidr:
                        _add_cidr_range(v4, v6, str(cidr), True)
        except OSError:
            continue
    return DualStackCIDRSet(v4, v6)


def _load_spamhaus_asndrop_json(path: Path) -> set[int]:
    out: set[int] = set()
    if not path.is_file():
        return out
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                asn = obj.get("asn")
                if isinstance(asn, int):
                    out.add(asn)
                elif isinstance(asn, str) and asn.isdigit():
                    out.add(int(asn))
    except OSError:
        pass
    return out


def _load_iptoasn_gz(path: Path) -> DualStackCIDRSet:
    if not path.is_file():
        return DualStackCIDRSet()
    v4: list[tuple[int, int, Any]] = []
    v6: list[tuple[int, int, Any]] = []
    try:
        with gzip.open(path, "rt", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                parts = line.rstrip("\r\n").split("\t")
                if len(parts) < 5:
                    continue
                start_s, end_s, asn_s, cc_s, desc_s = parts[:5]
                if asn_s == "0" or not asn_s.isdigit():
                    continue
                try:
                    s_ip = ipaddress.ip_address(start_s)
                    e_ip = ipaddress.ip_address(end_s)
                except ValueError:
                    continue
                if s_ip.version != e_ip.version:
                    continue
                val = (int(asn_s), cc_s.upper(), desc_s.strip())
                if s_ip.version == 4:
                    v4.append((int(s_ip), int(e_ip), val))
                else:
                    v6.append((int(s_ip), int(e_ip), val))
    except OSError:
        return DualStackCIDRSet()
    return DualStackCIDRSet(v4, v6)


def _load_sapics_country_csv(paths: Sequence[Path]) -> DualStackCIDRSet:
    v4: list[tuple[int, int, Any]] = []
    v6: list[tuple[int, int, Any]] = []
    for path in paths:
        if not path.is_file():
            continue
        try:
            with path.open("r", encoding="utf-8", errors="ignore", newline="") as fh:
                reader = csv.reader(fh)
                for row in reader:
                    if len(row) < 3:
                        continue
                    start_s, end_s, cc_s = row[0].strip(), row[1].strip(), row[2].strip().upper()
                    if not cc_s:
                        continue
                    try:
                        s_ip = ipaddress.ip_address(start_s)
                        e_ip = ipaddress.ip_address(end_s)
                    except ValueError:
                        continue
                    if s_ip.version != e_ip.version:
                        continue
                    if s_ip.version == 4:
                        v4.append((int(s_ip), int(e_ip), cc_s))
                    else:
                        v6.append((int(s_ip), int(e_ip), cc_s))
        except OSError:
            continue
    return DualStackCIDRSet(v4, v6)


def _build_static_cidr_set(cidrs: Iterable[str]) -> DualStackCIDRSet:
    v4: list[tuple[int, int, Any]] = []
    v6: list[tuple[int, int, Any]] = []
    for c in cidrs:
        _add_cidr_range(v4, v6, c, True)
    return DualStackCIDRSet(v4, v6)


def ensure_intel_feeds(
    rules: HygieneRules,
    log: Callable[[str], None] | None = None,
) -> ThreatIntel:
    cache_dir = Path(rules.cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    intel = ThreatIntel(proxy_heavy_cidrs=_build_static_cidr_set(rules.proxy_heavy_cidrs))

    file_map: dict[str, Path] = {}
    for name, url in rules.feeds.items():
        ext = ".dat"
        for candidate_ext in (".tsv.gz", ".json", ".csv", ".netset", ".ipv4", ".ipv6", ".txt"):
            if url.lower().endswith(candidate_ext):
                ext = candidate_ext
                break
        dest = cache_dir / f"{name}{ext}"
        file_map[name] = dest
        ok, status = _download_feed(url, dest, rules.cache_ttl_hours)
        intel.feed_status[name] = status if ok else f"failed: {status}"
        if log:
            log(f"Hygiene feed '{name}': {intel.feed_status[name]}")

    intel.spamhaus_drop = _load_spamhaus_drop_json(
        [p for k, p in file_map.items() if k in ("spamhaus_drop_v4", "spamhaus_drop_v6")]
    )
    if "spamhaus_asndrop" in file_map:
        intel.spamhaus_asndrop = _load_spamhaus_asndrop_json(file_map["spamhaus_asndrop"])
    if "iptoasn_combined" in file_map:
        intel.iptoasn = _load_iptoasn_gz(file_map["iptoasn_combined"])
    intel.sapics_country = _load_sapics_country_csv(
        [p for k, p in file_map.items() if k in ("sapics_country_v4", "sapics_country_v6")]
    )
    if "firehol_level1" in file_map:
        intel.firehol_level1 = _load_netset_file(file_map["firehol_level1"])
    if "firehol_level2" in file_map:
        intel.firehol_level2 = _load_netset_file(file_map["firehol_level2"])
    if "firehol_proxies" in file_map:
        intel.firehol_proxies = _load_netset_file(file_map["firehol_proxies"])
    if "abuseipdb_s100_30d" in file_map:
        intel.abuseipdb_s100_30d = _load_netset_file(file_map["abuseipdb_s100_30d"])

    return intel


# ==============================================================================
# URI & remark parsing
# ==============================================================================

def _parse_remark(raw_remark: str) -> tuple[str, int]:
    cleaned = _REMARK_WARN_RE.sub(" ", urllib.parse.unquote(raw_remark)).strip()
    m = _STARS_RE.search(cleaned)
    stars = int(m.group(1)) if m else 0
    return cleaned, stars


def _safe_b64decode(data: str) -> bytes:
    s = data.strip()
    pad = (-len(s)) % 4
    if pad:
        s += "=" * pad
    try:
        return base64.urlsafe_b64decode(s.encode("ascii"))
    except Exception:
        return base64.b64decode(s.encode("ascii", errors="ignore"))


def _parse_proxy_uri(uri: str, idx: int) -> ParsedNode | None:
    line = uri.strip()
    if not line or "://" not in line:
        return None
    scheme, rest = line.split("://", 1)
    scheme = scheme.lower().strip()

    if scheme == "vmess":
        body = rest
        frag = ""
        if "#" in body:
            body, frag = body.split("#", 1)
        try:
            obj = json.loads(_safe_b64decode(body).decode("utf-8", errors="ignore"))
        except Exception:
            return None
        host = str(obj.get("add") or "").strip()
        port_raw = obj.get("port")
        port = int(port_raw) if str(port_raw or "").isdigit() else None
        remark_raw = str(obj.get("ps") or frag or "")
        remark, stars = _parse_remark(remark_raw)
        transport = str(obj.get("net") or "tcp").lower()
        security = str(obj.get("tls") or "").lower()
        sni = str(obj.get("sni") or obj.get("host") or "").strip().lower()
        cred_id = str(obj.get("id") or "").strip()
        return ParsedNode(
            orig_idx=idx,
            uri=line,
            scheme=scheme,
            host=host,
            port=port,
            remark=remark,
            stars=stars,
            transport=transport,
            security=security,
            sni=sni,
            cred_id=cred_id,
        )

    parsed = urllib.parse.urlsplit(line)
    host = (parsed.hostname or "").strip()
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        port = None
    remark, stars = _parse_remark(parsed.fragment or "")
    qs = urllib.parse.parse_qs(parsed.query)
    transport = (qs.get("type", ["tcp"])[0] or "tcp").strip().lower()
    security = (qs.get("security", [""])[0] or "").strip().lower()
    sni = (qs.get("sni", qs.get("peer", qs.get("host", [""])))[0] or "").strip().lower()
    pbk = (qs.get("pbk", [""])[0] or "").strip()
    sid = (qs.get("sid", [""])[0] or "").strip()
    cred_user = (parsed.username or "").strip()
    cred_id = pbk or (f"{cred_user}:{sid}" if sid else cred_user)

    return ParsedNode(
        orig_idx=idx,
        uri=line,
        scheme=scheme,
        host=host,
        port=port,
        remark=remark,
        stars=stars,
        transport=transport,
        security=security,
        sni=sni,
        cred_id=cred_id,
    )


def _is_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    h = host.strip().strip("[]")
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        return None


def _ip_subnet_bucket(ip_str: str) -> str:
    ip_obj = _is_ip_literal(ip_str)
    if ip_obj is None:
        return ""
    if ip_obj.version == 4:
        return str(ipaddress.ip_network(f"{ip_obj}/16", strict=False))
    return str(ipaddress.ip_network(f"{ip_obj}/48", strict=False))


def _resolve_hosts(hosts: set[str], max_workers: int = 16) -> dict[str, list[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    results: dict[str, list[ipaddress.IPv4Address | ipaddress.IPv6Address]] = {}
    to_resolve: list[str] = []
    for h in hosts:
        lit = _is_ip_literal(h)
        if lit is not None:
            results[h] = [lit]
        else:
            to_resolve.append(h)

    if not to_resolve:
        return results

    def _lookup(hostname: str) -> tuple[str, list[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
        ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        seen: set[str] = set()
        try:
            for info in socket.getaddrinfo(hostname, None):
                ip_s = info[4][0]
                if ip_s in seen:
                    continue
                seen.add(ip_s)
                try:
                    ips.append(ipaddress.ip_address(ip_s))
                except ValueError:
                    continue
        except (OSError, UnicodeError, ValueError):
            pass
        return hostname, ips

    with ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(to_resolve)))) as pool:
        futs = [pool.submit(_lookup, h) for h in to_resolve]
        for fut in as_completed(futs):
            h, ips = fut.result()
            results[h] = ips
    return results


# ==============================================================================
# Candidate metadata extraction & blacklist helpers
# ==============================================================================

def _extract_attr_or_key(obj: Any, names: Sequence[str]) -> Any:
    if isinstance(obj, Mapping):
        for name in names:
            if name in obj and obj[name] not in (None, ""):
                return obj[name]
    else:
        for name in names:
            val = getattr(obj, name, None)
            if val not in (None, ""):
                return val
    return None


def _build_exit_index(ctx_candidates: Iterable[Any] | None) -> dict[str, ExitMetadata]:
    index: dict[str, ExitMetadata] = {}
    if not ctx_candidates:
        return index
    for cand in ctx_candidates:
        raw_uri = _extract_attr_or_key(cand, ("raw_uri", "uri", "link", "config_uri"))
        if not raw_uri:
            continue
        uri_str = str(raw_uri).strip()
        exit_ip = str(_extract_attr_or_key(cand, ("exit_ip", "outbound_ip", "ip")) or "").strip()
        exit_cc = str(_extract_attr_or_key(cand, ("exit_country", "country_code", "country", "cc")) or "").strip().upper()
        exit_city = str(_extract_attr_or_key(cand, ("exit_city", "city", "geo_city")) or "").strip()
        asn_raw = _extract_attr_or_key(cand, ("exit_asn", "asn"))
        exit_asn: int | None = None
        if isinstance(asn_raw, int):
            exit_asn = asn_raw
        elif isinstance(asn_raw, str):
            digits = re.sub(r"[^0-9]", "", asn_raw)
            if digits:
                exit_asn = int(digits)
        exit_provider = str(
            _extract_attr_or_key(cand, ("exit_provider", "provider", "org", "isp", "as_org")) or ""
        ).strip()

        meta = ExitMetadata(
            exit_ip=exit_ip,
            exit_country=exit_cc,
            exit_city=exit_city,
            exit_asn=exit_asn,
            exit_provider=exit_provider,
        )
        index[uri_str] = meta
        base_uri = uri_str.split("#", 1)[0]
        if base_uri not in index:
            index[base_uri] = meta
    return index


def _should_blacklist(reason: str, allow_list: tuple[str, ...]) -> bool:
    if not reason:
        return False
    r = reason.lower()
    if not allow_list:
        return True
    return any(key in r for key in allow_list)


def _append_blacklist(blacklist_path: Path, entries: Iterable[str]) -> int:
    unique_new: list[str] = []
    existing: set[str] = set()
    if blacklist_path.is_file():
        try:
            existing = {
                line.strip()
                for line in blacklist_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                if line.strip()
            }
        except OSError:
            existing = set()

    for entry in entries:
        e = entry.strip()
        if e and e not in existing:
            existing.add(e)
            unique_new.append(e)

    if not unique_new:
        return 0

    blacklist_path.parent.mkdir(parents=True, exist_ok=True)
    with blacklist_path.open("a", encoding="utf-8") as fh:
        for e in unique_new:
            fh.write(f"{e}\n")
    return len(unique_new)


def _bump(counter: dict[str, int], key: str) -> None:
    counter[key] = counter.get(key, 0) + 1


# ==============================================================================
# Core filter & capping
# ==============================================================================

def _apply_cluster_caps(
    rows: list[ParsedNode],
    rules: HygieneRules,
    stats: HygieneStats,
) -> list[ParsedNode]:
    # Sort so best nodes win every group: unwarned first, then highest stars, then original order.
    ranked = sorted(rows, key=lambda r: (len(r.warnings) > 0, -r.stars, r.orig_idx))
    kept: list[ParsedNode] = []

    asn_city_counts: dict[tuple[str, str], int] = {}
    asn_global_counts: dict[str, int] = {}
    cred_counts: dict[str, int] = {}
    cc_prov_counts: dict[tuple[str, str], int] = {}

    for row in ranked:
        pruned_reason = ""

        if rules.max_per_asn_city > 0:
            asn_key = str(row.exit_asn) if row.exit_asn is not None else (row.exit_provider.lower() or "unknown")
            city_key = row.exit_city.strip().lower() or row.exit_cluster_key or row.exit_cc.lower() or "unknown"
            key = (asn_key, city_key)
            if asn_city_counts.get(key, 0) >= rules.max_per_asn_city:
                pruned_reason = "cap_asn_city"

        if not pruned_reason and rules.max_per_asn_global > 0:
            asn_key = str(row.exit_asn) if row.exit_asn is not None else (row.exit_provider.lower() or "")
            if asn_key and asn_global_counts.get(asn_key, 0) >= rules.max_per_asn_global:
                pruned_reason = "cap_asn_global"

        if not pruned_reason and rules.max_per_credential_cluster > 0 and row.credential_cluster_key:
            if cred_counts.get(row.credential_cluster_key, 0) >= rules.max_per_credential_cluster:
                pruned_reason = "cap_credential_cluster"

        if not pruned_reason and rules.max_per_country_provider > 0:
            prov_key = row.exit_provider.strip().lower() or (f"as{row.exit_asn}" if row.exit_asn else "unknown")
            cc_prov_key = (row.exit_cc or "XX", prov_key)
            if cc_prov_counts.get(cc_prov_key, 0) >= rules.max_per_country_provider:
                pruned_reason = "cap_country_provider"

        if pruned_reason:
            stats.cap_pruned_count += 1
            _bump(stats.hard_drop_reasons, pruned_reason)
            continue

        kept.append(row)
        if rules.max_per_asn_city > 0:
            asn_key = str(row.exit_asn) if row.exit_asn is not None else (row.exit_provider.lower() or "unknown")
            city_key = row.exit_city.strip().lower() or row.exit_cluster_key or row.exit_cc.lower() or "unknown"
            asn_city_counts[(asn_key, city_key)] = asn_city_counts.get((asn_key, city_key), 0) + 1
        if rules.max_per_asn_global > 0:
            asn_key = str(row.exit_asn) if row.exit_asn is not None else (row.exit_provider.lower() or "")
            if asn_key:
                asn_global_counts[asn_key] = asn_global_counts.get(asn_key, 0) + 1
        if rules.max_per_credential_cluster > 0 and row.credential_cluster_key:
            cred_counts[row.credential_cluster_key] = cred_counts.get(row.credential_cluster_key, 0) + 1
        if rules.max_per_country_provider > 0:
            prov_key = row.exit_provider.strip().lower() or (f"as{row.exit_asn}" if row.exit_asn else "unknown")
            cc_prov_key = (row.exit_cc or "XX", prov_key)
            cc_prov_counts[cc_prov_key] = cc_prov_counts.get(cc_prov_key, 0) + 1

    return kept


def apply_hygiene_filter(
    output_path: str | Path,
    blacklist_path: str | Path,
    rules_path: str | Path,
    ctx_candidates: Iterable[Any] | None = None,
    log: Callable[[str], None] | None = None,
) -> HygieneStats:
    out_file = Path(output_path)
    bl_file = Path(blacklist_path)
    rules = load_hygiene_rules(rules_path)
    stats = HygieneStats()

    if not out_file.is_file():
        return stats

    raw_lines = [
        line.strip()
        for line in out_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        if line.strip()
    ]
    stats.input_count = len(raw_lines)
    if not raw_lines:
        return stats

    intel = ensure_intel_feeds(rules, log=log)
    stats.feed_status = dict(intel.feed_status)

    parsed_nodes: list[ParsedNode] = []
    hosts_to_resolve: set[str] = set()
    for idx, line in enumerate(raw_lines):
        node = _parse_proxy_uri(line, idx)
        if node is None:
            stats.hard_dropped_count += 1
            _bump(stats.hard_drop_reasons, "unparseable_uri")
            continue
        parsed_nodes.append(node)
        hosts_to_resolve.add(node.host)

    resolved_map = _resolve_hosts(hosts_to_resolve)
    exit_index = _build_exit_index(ctx_candidates)

    survivors: list[ParsedNode] = []
    new_blacklist_entries: list[str] = []

    for node in parsed_nodes:
        hard_reason = ""
        warnings = node.warnings
        host_lit = _is_ip_literal(node.host)
        is_domain = host_lit is None
        resolved_ips = resolved_map.get(node.host, [])

        # Domain hygiene checks
        if is_domain:
            warnings.add("dom")
            host_l = node.host.lower().rstrip(".")
            tld = host_l.rsplit(".", 1)[-1] if "." in host_l else ""
            if tld and tld in rules.denylisted_tlds:
                hard_reason = "denylisted_tld"
            elif any(host_l == s or host_l.endswith("." + s) for s in rules.denylisted_domain_suffixes):
                hard_reason = "denylisted_domain_suffix"
            elif rules.drop_domains:
                hard_reason = "toggle_drop_domains"

        if not hard_reason and node.transport == "grpc":
            warnings.add("grpc")
            if rules.drop_grpc:
                hard_reason = "toggle_drop_grpc"

        if not hard_reason and (host_lit is not None and node.security == "tls" and not node.sni):
            warnings.add("tls-ip")
            if rules.drop_bare_ip_tls:
                hard_reason = "toggle_drop_bare_ip_tls"

        if not hard_reason and node.port is not None and node.port not in rules.allowed_ports:
            warnings.add("port")
            if rules.drop_nonstandard_ports:
                hard_reason = "toggle_drop_nonstandard_ports"

        # 1. Entry IP checks
        entry_proxy_hit = False
        if not hard_reason and resolved_ips:
            for ip_obj in resolved_ips:
                if intel.spamhaus_drop.contains(ip_obj):
                    hard_reason = "entry_spamhaus_drop"
                    break
                if intel.firehol_level1.contains(ip_obj):
                    hard_reason = "entry_firehol_level1"
                    break
                if intel.firehol_level2.contains(ip_obj):
                    hard_reason = "entry_firehol_level2"
                    break
                if intel.abuseipdb_s100_30d.contains(ip_obj):
                    hard_reason = "entry_abuseipdb_s100_30d"
                    break

                asn_info = intel.iptoasn.lookup(ip_obj)
                entry_asn: int | None = asn_info[0] if asn_info else None
                if entry_asn is not None:
                    if entry_asn in intel.spamhaus_asndrop:
                        hard_reason = "entry_spamhaus_asndrop"
                        break
                    if entry_asn in rules.blocked_asns:
                        hard_reason = "entry_blocked_asn"
                        break

                if (
                    intel.firehol_proxies.contains(ip_obj)
                    or (entry_asn is not None and entry_asn in rules.proxy_heavy_asns)
                    or intel.proxy_heavy_cidrs.contains(ip_obj)
                ):
                    entry_proxy_hit = True

        if entry_proxy_hit:
            warnings.add("proxy")
            if not hard_reason and rules.drop_proxy_lists:
                hard_reason = "toggle_drop_proxy_lists"

        # 2. Exit metadata checks
        meta = exit_index.get(node.uri) or exit_index.get(node.uri.split("#", 1)[0])
        if meta is None or not meta.exit_ip:
            warnings.add("unverified")
            if not hard_reason and rules.drop_unverified:
                hard_reason = "toggle_drop_unverified"
        else:
            node.exit_ip = meta.exit_ip
            node.exit_cc = meta.exit_country
            node.exit_city = meta.exit_city
            node.exit_asn = meta.exit_asn
            node.exit_provider = meta.exit_provider
            node.exit_cluster_key = _ip_subnet_bucket(meta.exit_ip)

            ex_ip_obj = _is_ip_literal(meta.exit_ip)
            if ex_ip_obj is not None:
                asn_info = intel.iptoasn.lookup(ex_ip_obj)
                if node.exit_asn is None and asn_info:
                    node.exit_asn = asn_info[0]
                if not node.exit_provider and asn_info:
                    node.exit_provider = asn_info[2]
                if not node.exit_cc:
                    cc_lookup = intel.sapics_country.lookup(ex_ip_obj)
                    if cc_lookup:
                        node.exit_cc = str(cc_lookup).upper()
                    elif asn_info:
                        node.exit_cc = str(asn_info[1]).upper()

                if not hard_reason:
                    if intel.spamhaus_drop.contains(ex_ip_obj):
                        hard_reason = "exit_spamhaus_drop"
                    elif intel.firehol_level1.contains(ex_ip_obj):
                        hard_reason = "exit_firehol_level1"
                    elif intel.firehol_level2.contains(ex_ip_obj):
                        hard_reason = "exit_firehol_level2"
                    elif intel.abuseipdb_s100_30d.contains(ex_ip_obj):
                        hard_reason = "exit_abuseipdb_s100_30d"
                    elif node.exit_asn is not None and node.exit_asn in intel.spamhaus_asndrop:
                        hard_reason = "exit_spamhaus_asndrop"
                    elif node.exit_asn is not None and node.exit_asn in rules.blocked_asns:
                        hard_reason = "exit_blocked_asn"
                    elif node.exit_cc and node.exit_cc in rules.blocked_countries:
                        hard_reason = "exit_blocked_country"
                    elif node.exit_provider and any(
                        sub in node.exit_provider.lower() for sub in rules.blocked_provider_substrings
                    ):
                        hard_reason = "exit_blocked_provider"

                exit_proxy_hit = (
                    intel.firehol_proxies.contains(ex_ip_obj)
                    or (node.exit_asn is not None and node.exit_asn in rules.proxy_heavy_asns)
                    or intel.proxy_heavy_cidrs.contains(ex_ip_obj)
                )
                if exit_proxy_hit:
                    warnings.add("proxy")
                    if not hard_reason and rules.drop_proxy_lists:
                        hard_reason = "toggle_drop_proxy_lists"

        if node.cred_id and node.port is not None:
            node.credential_cluster_key = f"{node.port}:{node.cred_id}:{node.sni}"

        if hard_reason:
            stats.hard_dropped_count += 1
            _bump(stats.hard_drop_reasons, hard_reason)
            if _should_blacklist(hard_reason, rules.blacklist_hard_reasons):
                new_blacklist_entries.append(node.uri.split("#", 1)[0])
            continue

        if warnings:
            stats.warned_count += 1
            for tag in warnings:
                _bump(stats.warning_tag_counts, tag)
        survivors.append(node)

    # Apply ASN+City, global ASN, credential-cluster, and legacy country+provider caps.
    capped = _apply_cluster_caps(survivors, rules, stats)

    # Final ordering: clean unwarned nodes first, then highest stars, then original order.
    # Remarks remain untouched (no warning tags added).
    capped.sort(key=lambda r: (len(r.warnings) > 0, -r.stars, r.orig_idx))

    out_file.write_text(
        "\n".join(row.uri for row in capped) + ("\n" if capped else ""),
        encoding="utf-8",
    )
    stats.output_count = len(capped)

    if new_blacklist_entries:
        stats.blacklist_added_count = _append_blacklist(bl_file, new_blacklist_entries)

    stats.log_lines.append(
        f"Hygiene complete: {stats.input_count} -> {stats.output_count} "
        f"(hard_dropped={stats.hard_dropped_count}, cap_pruned={stats.cap_pruned_count}, "
        f"warned={stats.warned_count}, blacklist_added={stats.blacklist_added_count})"
    )
    return stats
