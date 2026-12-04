"""Post-export security hygiene, threat-intel, and decluttering filter for xFlowOnline."""
from __future__ import annotations

from bisect import bisect_right
import base64
import csv
from dataclasses import dataclass, field
import gzip
import ipaddress
import json
import logging
from pathlib import Path
import re
import socket
import sqlite3
import time
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit
import httpx
import yaml

logger = logging.getLogger("xflow_ci.hygiene")

WARNING_EMOJI = "\u26a0\ufe0f"

_COUNTRY_TO_CONTINENT: dict[str, str] = {
    # Europe
    "AD": "EU", "AL": "EU", "AT": "EU", "AX": "EU", "BA": "EU", "BE": "EU",
    "BG": "EU", "BY": "EU", "CH": "EU", "CY": "EU", "CZ": "EU", "DE": "EU",
    "DK": "EU", "EE": "EU", "ES": "EU", "FI": "EU", "FO": "EU", "FR": "EU",
    "GB": "EU", "GG": "EU", "GI": "EU", "GR": "EU", "HR": "EU", "HU": "EU",
    "IE": "EU", "IM": "EU", "IS": "EU", "IT": "EU", "JE": "EU", "LI": "EU",
    "LT": "EU", "LU": "EU", "LV": "EU", "MC": "EU", "MD": "EU", "ME": "EU",
    "MK": "EU", "MT": "EU", "NL": "EU", "NO": "EU", "PL": "EU", "PT": "EU",
    "RO": "EU", "RS": "EU", "RU": "EU", "SE": "EU", "SI": "EU", "SK": "EU",
    "SM": "EU", "UA": "EU", "UK": "EU", "VA": "EU", "XK": "EU",
    # North America
    "AG": "NA", "AW": "NA", "BB": "NA", "BM": "NA", "BS": "NA", "BZ": "NA",
    "CA": "NA", "CR": "NA", "CU": "NA", "CW": "NA", "DM": "NA", "DO": "NA",
    "GD": "NA", "GL": "NA", "GT": "NA", "HN": "NA", "HT": "NA", "JM": "NA",
    "KN": "NA", "KY": "NA", "LC": "NA", "MX": "NA", "NI": "NA", "PA": "NA",
    "PR": "NA", "SV": "NA", "TT": "NA", "US": "NA", "VC": "NA", "VG": "NA",
    "VI": "NA",
    # South America
    "AR": "SA", "BO": "SA", "BR": "SA", "CL": "SA", "CO": "SA", "EC": "SA",
    "FK": "SA", "GF": "SA", "GY": "SA", "PE": "SA", "PY": "SA", "SR": "SA",
    "UY": "SA", "VE": "SA",
    # Asia
    "AE": "AS", "AF": "AS", "AM": "AS", "AZ": "AS", "BD": "AS", "BH": "AS",
    "BN": "AS", "BT": "AS", "CN": "AS", "GE": "AS", "HK": "AS", "ID": "AS",
    "IL": "AS", "IN": "AS", "IQ": "AS", "IR": "AS", "JO": "AS", "JP": "AS",
    "KG": "AS", "KH": "AS", "KP": "AS", "KR": "AS", "KW": "AS", "KZ": "AS",
    "LA": "AS", "LB": "AS", "LK": "AS", "MM": "AS", "MN": "AS", "MO": "AS",
    "MV": "AS", "MY": "AS", "NP": "AS", "OM": "AS", "PH": "AS", "PK": "AS",
    "PS": "AS", "QA": "AS", "SA": "AS", "SG": "AS", "SY": "AS", "TH": "AS",
    "TJ": "AS", "TL": "AS", "TM": "AS", "TR": "EU", "TW": "AS", "UZ": "AS",
    "VN": "AS", "YE": "AS",
    # Oceania
    "AU": "OC", "FJ": "OC", "GU": "OC", "NC": "OC", "NZ": "OC", "PF": "OC",
    "PG": "OC", "WS": "OC",
    # Africa
    "AO": "AF", "BF": "AF", "BI": "AF", "BJ": "AF", "BW": "AF", "CD": "AF",
    "CF": "AF", "CG": "AF", "CI": "AF", "CM": "AF", "CV": "AF", "DJ": "AF",
    "DZ": "AF", "EG": "AF", "ER": "AF", "ET": "AF", "GA": "AF", "GH": "AF",
    "GM": "AF", "GN": "AF", "GQ": "AF", "GW": "AF", "KE": "AF", "KM": "AF",
    "LR": "AF", "LS": "AF", "LY": "AF", "MA": "AF", "MG": "AF", "ML": "AF",
    "MR": "AF", "MU": "AF", "MW": "AF", "MZ": "AF", "NA": "AF", "NE": "AF",
    "NG": "AF", "RW": "AF", "SC": "AF", "SD": "AF", "SL": "AF", "SN": "AF",
    "SO": "AF", "SS": "AF", "ST": "AF", "SZ": "AF", "TD": "AF", "TG": "AF",
    "TN": "AF", "TZ": "AF", "UG": "AF", "ZA": "AF", "ZM": "AF", "ZW": "AF",
}

_ORG_STOPWORDS = frozenset({
    "inc", "llc", "ltd", "gmbh", "corp", "corporation", "co", "company",
    "networks", "network", "solutions", "hosting", "host", "cloud",
    "international", "intl", "limited", "group", "as", "sro", "ou", "ab",
    "bv", "nv", "ag", "sa", "pty", "plc", "technologies", "technology",
    "telecom", "communications", "communication", "services", "service",
    "internet", "online", "data", "center", "datacenter", "server", "servers",
    "systems", "system", "the", "and", "of", "for", "llp", "ooo", "jsc",
})


class HygieneFeedError(RuntimeError):
    """Raised when a required external feed cannot be fetched and has no cached copy."""


@dataclass(frozen=True)
class ExitMetadata:
    exit_ip: str | None = None
    exit_country: str | None = None
    exit_asn: int | None = None
    exit_provider: str | None = None


@dataclass
class HygieneFilterResult:
    input_count: int
    hard_dropped_count: int
    warned_count: int
    cap_pruned_count: int
    surviving_count: int
    blacklist_added_count: int
    hard_drop_reasons: dict[str, int] = field(default_factory=dict)
    warning_tag_counts: dict[str, int] = field(default_factory=dict)

    def to_meta_dict(self) -> dict[str, Any]:
        return {
            "input_count": self.input_count,
            "hard_dropped_count": self.hard_dropped_count,
            "warned_count": self.warned_count,
            "cap_pruned_count": self.cap_pruned_count,
            "surviving_count": self.surviving_count,
            "blacklist_added_count": self.blacklist_added_count,
            "hard_drop_reasons": dict(sorted(self.hard_drop_reasons.items())),
            "warning_tag_counts": dict(sorted(self.warning_tag_counts.items())),
        }


class IntervalSet:
    """Fast O(log N) merged IPv4/IPv6 integer range membership set."""

    def __init__(self) -> None:
        self._v4_raw: list[tuple[int, int]] = []
        self._v6_raw: list[tuple[int, int]] = []
        self._v4_starts: list[int] = []
        self._v4_ends: list[int] = []
        self._v6_starts: list[int] = []
        self._v6_ends: list[int] = []

    def add_cidr_or_ip(self, token: str) -> None:
        raw = token.strip()
        if not raw:
            return
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            return
        pair = (int(net.network_address), int(net.broadcast_address))
        if net.version == 4:
            self._v4_raw.append(pair)
        else:
            self._v6_raw.append(pair)

    def finalize(self) -> None:
        self._v4_starts, self._v4_ends = self._merge(self._v4_raw)
        self._v6_starts, self._v6_ends = self._merge(self._v6_raw)
        self._v4_raw.clear()
        self._v6_raw.clear()

    @staticmethod
    def _merge(pairs: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
        if not pairs:
            return [], []
        pairs.sort()
        starts: list[int] = []
        ends: list[int] = []
        cur_s, cur_e = pairs[0]
        for s, e in pairs[1:]:
            if s <= cur_e + 1:
                if e > cur_e:
                    cur_e = e
            else:
                starts.append(cur_s)
                ends.append(cur_e)
                cur_s, cur_e = s, e
        starts.append(cur_s)
        ends.append(cur_e)
        return starts, ends

    def contains(self, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        val = int(ip_obj)
        if ip_obj.version == 4:
            starts, ends = self._v4_starts, self._v4_ends
        else:
            starts, ends = self._v6_starts, self._v6_ends
        idx = bisect_right(starts, val) - 1
        return idx >= 0 and val <= ends[idx]


class RangeMap:
    """Fast O(log N) lookup table for sorted non-overlapping IP ranges."""

    def __init__(self) -> None:
        self._v4: list[tuple[int, int, Any]] = []
        self._v6: list[tuple[int, int, Any]] = []
        self._v4_starts: list[int] = []
        self._v4_ends: list[int] = []
        self._v4_vals: list[Any] = []
        self._v6_starts: list[int] = []
        self._v6_ends: list[int] = []
        self._v6_vals: list[Any] = []

    def add_range(self, start_str: str, end_str: str, value: Any) -> None:
        try:
            s_ip = ipaddress.ip_address(start_str.strip())
            e_ip = ipaddress.ip_address(end_str.strip())
        except ValueError:
            return
        if s_ip.version != e_ip.version:
            return
        s_int, e_int = int(s_ip), int(e_ip)
        if e_int < s_int:
            return
        if s_ip.version == 4:
            self._v4.append((s_int, e_int, value))
        else:
            self._v6.append((s_int, e_int, value))

    def finalize(self) -> None:
        self._v4.sort(key=lambda item: item[0])
        self._v6.sort(key=lambda item: item[0])
        self._v4_starts = [item[0] for item in self._v4]
        self._v4_ends = [item[1] for item in self._v4]
        self._v4_vals = [item[2] for item in self._v4]
        self._v6_starts = [item[0] for item in self._v6]
        self._v6_ends = [item[1] for item in self._v6]
        self._v6_vals = [item[2] for item in self._v6]
        self._v4.clear()
        self._v6.clear()

    def lookup(self, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Any:
        val = int(ip_obj)
        if ip_obj.version == 4:
            starts, ends, vals = self._v4_starts, self._v4_ends, self._v4_vals
        else:
            starts, ends, vals = self._v6_starts, self._v6_ends, self._v6_vals
        idx = bisect_right(starts, val) - 1
        if idx >= 0 and val <= ends[idx]:
            return vals[idx]
        return None


@dataclass
class ThreatIntelStore:
    spamhaus_drop: IntervalSet
    spamhaus_asndrop: set[int]
    firehol_level1: IntervalSet
    firehol_proxies: IntervalSet
    iptoasn: RangeMap
    sapics_country: RangeMap


def _fetch_or_cache_feed(
    name: str,
    url: str,
    cache_dir: Path,
    ttl_hours: float,
    timeout_sec: float,
) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    ext = ".tsv.gz" if url.endswith(".gz") else (".json" if url.endswith(".json") else ".dat")
    cache_path = cache_dir / f"{name}{ext}"

    if cache_path.is_file() and cache_path.stat().st_size > 0 and ttl_hours > 0:
        age_hours = (time.time() - cache_path.stat().st_mtime) / 3600.0
        if age_hours < ttl_hours:
            return cache_path

    tmp_path = cache_dir / f"{name}{ext}.tmp"
    try:
        with httpx.Client(follow_redirects=True, timeout=timeout_sec) as client:
            with client.stream("GET", url, headers={"User-Agent": "xflow-hygiene-filter/1.0"}) as resp:
                resp.raise_for_status()
                with tmp_path.open("wb") as fh:
                    for chunk in resp.iter_bytes(chunk_size=65536):
                        if chunk:
                            fh.write(chunk)
        if not tmp_path.is_file() or tmp_path.stat().st_size == 0:
            raise ValueError(f"Empty download payload for {name}")
        tmp_path.replace(cache_path)
        logger.info("Downloaded feed '%s' -> %s", name, cache_path)
        return cache_path
    except Exception as err:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        if cache_path.is_file() and cache_path.stat().st_size > 0:
            logger.warning("Feed '%s' download failed (%s); using cached file %s", name, err, cache_path)
            return cache_path
        raise HygieneFeedError(f"Required feed '{name}' failed ({err}) and no cached copy exists.") from err


def _load_spamhaus_drop(path: Path, target: IntervalSet) -> None:
    count = 0
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        raw = line.strip()
        if not raw:
            continue
        obj = json.loads(raw)
        if obj.get("type") == "metadata":
            continue
        cidr = obj.get("cidr")
        if cidr:
            target.add_cidr_or_ip(str(cidr))
            count += 1
    if count == 0:
        raise ValueError(f"Parsed zero CIDR entries from {path}")


def _load_spamhaus_asndrop(path: Path) -> set[int]:
    asns: set[int] = set()
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        raw = line.strip()
        if not raw:
            continue
        obj = json.loads(raw)
        if obj.get("type") == "metadata":
            continue
        asn = obj.get("asn")
        if asn is not None:
            asns.add(int(asn))
    if not asns:
        raise ValueError(f"Parsed zero ASNs from {path}")
    return asns


def _load_netset(path: Path, target: IntervalSet) -> None:
    count = 0
    with path.open("r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            stripped = line.split("#", 1)[0].split(";", 1)[0].strip()
            if not stripped:
                continue
            target.add_cidr_or_ip(stripped)
            count += 1
    if count == 0:
        raise ValueError(f"Parsed zero entries from {path}")


def _load_iptoasn(path: Path) -> RangeMap:
    rmap = RangeMap()
    count = 0
    with gzip.open(path, "rt", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            parts = line.rstrip("\r\n").split("\t")
            if len(parts) < 5:
                continue
            start_s, end_s, asn_s, cc_s, desc_s = parts[0], parts[1], parts[2], parts[3], parts[4]
            try:
                asn_val = int(asn_s)
            except ValueError:
                asn_val = 0
            cc_val = cc_s.strip().upper()
            if cc_val in {"", "NONE", "ZZ", "XX"}:
                cc_val = ""
            rmap.add_range(start_s, end_s, (asn_val, cc_val, desc_s.strip()))
            count += 1
    if count == 0:
        raise ValueError(f"Parsed zero rows from {path}")
    rmap.finalize()
    return rmap


def _load_sapics_country(paths: list[Path]) -> RangeMap:
    rmap = RangeMap()
    count = 0
    for path in paths:
        with path.open("r", encoding="utf-8", errors="ignore", newline="") as fh:
            reader = csv.reader(fh)
            for row in reader:
                if len(row) < 3:
                    continue
                cc = row[2].strip().upper()
                if len(cc) == 2 and cc not in {"ZZ", "XX"}:
                    rmap.add_range(row[0], row[1], cc)
                    count += 1
    if count == 0:
        raise ValueError("Parsed zero rows from sapics country CSVs")
    rmap.finalize()
    return rmap


def load_threat_intel(rules: dict[str, Any], base_dir: Path) -> ThreatIntelStore:
    cache_cfg = rules.get("cache", {})
    raw_cache_dir = Path(str(cache_cfg.get("dir", "data/feeds_cache")))
    cache_dir = raw_cache_dir if raw_cache_dir.is_absolute() else (base_dir / raw_cache_dir)
    ttl_hours = float(cache_cfg.get("ttl_hours", 6.0))
    timeout_sec = float(cache_cfg.get("timeout_sec", 45.0))
    feeds_cfg = rules.get("feeds", {})

    required = [
        "spamhaus_drop_v4",
        "spamhaus_drop_v6",
        "spamhaus_asndrop",
        "iptoasn_combined",
        "sapics_country_v4",
        "sapics_country_v6",
        "firehol_level1",
        "firehol_proxies",
    ]
    paths: dict[str, Path] = {}
    for key in required:
        url = feeds_cfg.get(key)
        if not url:
            raise HygieneFeedError(f"Missing required feed URL '{key}' in hygiene_rules.yaml")
        paths[key] = _fetch_or_cache_feed(key, str(url), cache_dir, ttl_hours, timeout_sec)

    try:
        sh_drop = IntervalSet()
        _load_spamhaus_drop(paths["spamhaus_drop_v4"], sh_drop)
        _load_spamhaus_drop(paths["spamhaus_drop_v6"], sh_drop)
        sh_drop.finalize()

        sh_asndrop = _load_spamhaus_asndrop(paths["spamhaus_asndrop"])

        fh_l1 = IntervalSet()
        _load_netset(paths["firehol_level1"], fh_l1)
        fh_l1.finalize()

        fh_proxies = IntervalSet()
        _load_netset(paths["firehol_proxies"], fh_proxies)
        for cidr in rules.get("proxy_heavy_cidrs", []):
            fh_proxies.add_cidr_or_ip(str(cidr))
        fh_proxies.finalize()

        iptoasn_map = _load_iptoasn(paths["iptoasn_combined"])
        sapics_map = _load_sapics_country([paths["sapics_country_v4"], paths["sapics_country_v6"]])
    except HygieneFeedError:
        raise
    except Exception as err:
        raise HygieneFeedError(f"Failed parsing cached feed data: {err}") from err

    return ThreatIntelStore(
        spamhaus_drop=sh_drop,
        spamhaus_asndrop=sh_asndrop,
        firehol_level1=fh_l1,
        firehol_proxies=fh_proxies,
        iptoasn=iptoasn_map,
        sapics_country=sapics_map,
    )


def _extract_host_from_any_uri(uri: str) -> str | None:
    stripped = uri.strip()
    if not stripped or "://" not in stripped:
        return None
    scheme, rest = stripped.split("://", 1)
    if scheme.lower() == "vmess":
        payload = rest.split("#", 1)[0].strip()
        padded = payload + "=" * (-len(payload) % 4)
        try:
            decoded = json.loads(base64.b64decode(padded).decode("utf-8", errors="ignore"))
            add = str(decoded.get("add", "")).strip().lower().rstrip(".")
            return add or None
        except Exception:
            pass
    try:
        parsed = urlsplit(stripped)
        return parsed.hostname.lower().rstrip(".") if parsed.hostname else None
    except Exception:
        return None


def _parse_remark(remark: str) -> tuple[int, str, str, str]:
    """Parse star count, exit country, exit provider, and cleaned remark without duplicate tags."""
    cleaned = re.sub(rf"{re.escape(WARNING_EMOJI)}\[[^\]]*\]\s*", "", remark).strip()
    parts = [p.strip() for p in cleaned.split("|")]

    stars = 0
    if parts:
        m_star = re.search(r"(\d+)\s*[×x*]?\s*★?", parts[0])
        if m_star:
            stars = int(m_star.group(1))

    exit_cc = ""
    if len(parts) >= 3:
        m_cc = re.match(r"^([A-Za-z]{2})\b", parts[2])
        if m_cc:
            exit_cc = m_cc.group(1).upper()

    exit_provider = parts[3] if len(parts) >= 4 and parts[3] else "Unknown"
    return stars, exit_cc, exit_provider, cleaned


def _inject_warning_in_remark(cleaned_remark: str, tags: list[str]) -> str:
    marker = f"{WARNING_EMOJI}[{','.join(tags)}] "
    idx = cleaned_remark.find("xFlowOnline-")
    if idx != -1:
        return cleaned_remark[:idx] + marker + cleaned_remark[idx:]
    return marker + cleaned_remark


def _build_exit_index(
    ctx_candidates: list[Any] | None,
    db_path: Path | None,
) -> dict[tuple[str, int | None], ExitMetadata]:
    index: dict[tuple[str, int | None], ExitMetadata] = {}

    if ctx_candidates:
        for cand in ctx_candidates:
            host = str(
                getattr(cand, "host", None)
                or getattr(cand, "address", None)
                or getattr(cand, "server", None)
                or ""
            ).strip().lower().rstrip(".")
            port_val = getattr(cand, "port", None)
            try:
                port = int(port_val) if port_val is not None else None
            except (TypeError, ValueError):
                port = None
            if not host:
                raw_uri = getattr(cand, "raw_uri", None) or getattr(cand, "uri", None)
                if raw_uri:
                    host = _extract_host_from_any_uri(str(raw_uri)) or ""
            if not host:
                continue
            exit_ip = getattr(cand, "exit_ip", None)
            exit_cc = getattr(cand, "exit_country", None) or getattr(cand, "country", None)
            exit_asn_raw = getattr(cand, "exit_asn", None)
            try:
                exit_asn = int(str(exit_asn_raw).upper().removeprefix("AS")) if exit_asn_raw else None
            except ValueError:
                exit_asn = None
            exit_prov = getattr(cand, "exit_provider", None) or getattr(cand, "isp", None)
            if any((exit_ip, exit_cc, exit_asn, exit_prov)):
                index[(host, port)] = ExitMetadata(
                    exit_ip=str(exit_ip).strip() if exit_ip else None,
                    exit_country=str(exit_cc).strip().upper() if exit_cc else None,
                    exit_asn=exit_asn,
                    exit_provider=str(exit_prov).strip() if exit_prov else None,
                )

    if db_path and db_path.is_file():
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            conn.row_factory = sqlite3.Row
            try:
                tables = [
                    r[0]
                    for r in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                ]
                for tbl in tables:
                    cols = {
                        r[1].lower(): r[1]
                        for r in conn.execute(f'PRAGMA table_info("{tbl}")').fetchall()
                    }
                    host_col = cols.get("host") or cols.get("address") or cols.get("server")
                    exit_ip_col = cols.get("exit_ip")
                    if not host_col or not exit_ip_col:
                        continue
                    port_col = cols.get("port")
                    cc_col = cols.get("exit_country") or cols.get("country")
                    asn_col = cols.get("exit_asn") or cols.get("asn")
                    prov_col = cols.get("exit_provider") or cols.get("exit_isp") or cols.get("isp")

                    select_cols = [f'"{host_col}" AS _host', f'"{exit_ip_col}" AS _exit_ip']
                    if port_col:
                        select_cols.append(f'"{port_col}" AS _port')
                    if cc_col:
                        select_cols.append(f'"{cc_col}" AS _cc')
                    if asn_col:
                        select_cols.append(f'"{asn_col}" AS _asn')
                    if prov_col:
                        select_cols.append(f'"{prov_col}" AS _prov')

                    for row in conn.execute(f'SELECT {", ".join(select_cols)} FROM "{tbl}"').fetchall():
                        h = str(row["_host"] or "").strip().lower().rstrip(".")
                        if not h:
                            continue
                        p = int(row["_port"]) if "_port" in row.keys() and row["_port"] is not None else None
                        if (h, p) in index:
                            continue
                        ex_ip = str(row["_exit_ip"]).strip() if row["_exit_ip"] else None
                        ex_cc = str(row["_cc"]).strip().upper() if "_cc" in row.keys() and row["_cc"] else None
                        ex_prov = str(row["_prov"]).strip() if "_prov" in row.keys() and row["_prov"] else None
                        ex_asn = None
                        if "_asn" in row.keys() and row["_asn"]:
                            try:
                                ex_asn = int(str(row["_asn"]).upper().removeprefix("AS"))
                            except ValueError:
                                ex_asn = None
                        if any((ex_ip, ex_cc, ex_asn, ex_prov)):
                            index[(h, p)] = ExitMetadata(ex_ip, ex_cc, ex_asn, ex_prov)
            finally:
                conn.close()
        except Exception as err:
            logger.debug("Read-only SQLite exit metadata introspection skipped: %s", err)

    return index


def _resolve_dns_all(host: str, dns_cache: dict[str, list[ipaddress.IPv4Address | ipaddress.IPv6Address]]) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if host in dns_cache:
        return dns_cache[host]
    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    seen: set[str] = set()
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        for info in infos:
            ip_str = info[4][0].split("%", 1)[0]
            if ip_str in seen:
                continue
            seen.add(ip_str)
            try:
                ips.append(ipaddress.ip_address(ip_str))
            except ValueError:
                continue
    except OSError:
        ips = []
    dns_cache[host] = ips
    return ips


def _org_tokens(name: str) -> set[str]:
    tokens = {
        tok
        for tok in re.findall(r"[a-z0-9]+", name.lower())
        if len(tok) >= 3 and tok not in _ORG_STOPWORDS
    }
    return tokens


def _same_operator(entry_as_name: str, entry_asn: int, exit_provider: str, exit_asn: int | None) -> bool:
    if exit_asn is not None and entry_asn > 0 and exit_asn == entry_asn:
        return True
    t1 = _org_tokens(entry_as_name)
    t2 = _org_tokens(exit_provider)
    return bool(t1 & t2)


def _match_suffix(host: str, suffixes: list[str]) -> str | None:
    for sfx in suffixes:
        s = sfx.strip().lower().lstrip(".")
        if s and (host == s or host.endswith("." + s)):
            return s
    return None


def _is_non_global(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def apply_hygiene_filter(
    candidate_file: Path,
    rules_path: Path,
    blacklist_file: Path,
    base_dir: Path,
    db_path: Path | None = None,
    ctx_candidates: list[Any] | None = None,
) -> HygieneFilterResult:
    if not rules_path.is_file():
        raise FileNotFoundError(f"Missing hygiene rules config at {rules_path}")
    rules = yaml.safe_load(rules_path.read_text(encoding="utf-8")) or {}

    raw_text = candidate_file.read_text(encoding="utf-8", errors="ignore")
    was_base64 = False
    lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if lines and not any("://" in ln for ln in lines):
        joined = "".join(lines)
        padded = joined + "=" * (-len(joined) % 4)
        try:
            decoded = base64.b64decode(padded).decode("utf-8", errors="strict")
            if "://" in decoded:
                was_base64 = True
                lines = [ln.strip() for ln in decoded.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        except Exception:
            pass

    intel = load_threat_intel(rules, base_dir)
    exit_index = _build_exit_index(ctx_candidates, db_path)

    toggles = rules.get("toggles", {})
    drop_domains = bool(toggles.get("drop_domains", False))
    drop_grpc = bool(toggles.get("drop_grpc", False))
    drop_bare_ip_tls = bool(toggles.get("drop_bare_ip_tls", False))
    drop_nonstandard_ports = bool(toggles.get("drop_nonstandard_ports", False))
    drop_proxy_lists = bool(toggles.get("drop_proxy_lists", False))
    drop_unverified = bool(toggles.get("drop_unverified", False))

    blocked_countries = {str(c).strip().upper() for c in rules.get("blocked_countries", ["IR", "RU", "BY", "CN"])}
    allowed_ports = {int(p) for p in rules.get("allowed_ports", [443, 8443])}
    max_per_group = max(1, int(rules.get("max_per_country_provider", 2)))
    denylisted_tlds = [str(x).lower().lstrip(".") for x in rules.get("denylisted_tlds", [])]
    denylisted_suffixes = [str(x).lower().lstrip(".") for x in rules.get("denylisted_domain_suffixes", [])]
    blocked_asns = {int(a) for a in rules.get("blocked_asns", [])}
    blocked_prov_subs = [str(s).lower() for s in rules.get("blocked_provider_substrings", [])]
    proxy_heavy_asns = {int(a) for a in rules.get("proxy_heavy_asns", [])}

    dns_cache: dict[str, list[ipaddress.IPv4Address | ipaddress.IPv6Address]] = {}
    hard_drop_reasons: dict[str, int] = {}
    warning_tag_counts: dict[str, int] = {}
    blacklist_entries: list[tuple[str, str]] = []

    @dataclass
    class _CandidateRow:
        orig_idx: int
        uri: str
        stars: int
        exit_cc: str
        exit_provider: str
        warnings: list[str]

    survivors: list[_CandidateRow] = []
    hard_dropped_count = 0

    def _record_drop(reason: str, bl_keys: list[str]) -> None:
        nonlocal hard_dropped_count
        hard_dropped_count += 1
        hard_drop_reasons[reason] = hard_drop_reasons.get(reason, 0) + 1
        for k in bl_keys:
            if k:
                blacklist_entries.append((k, reason))

    for idx, line in enumerate(lines):
        if "://" not in line:
            continue
        scheme = line.split("://", 1)[0].lower()
        if scheme != "vless":
            host = _extract_host_from_any_uri(line)
            _record_drop(f"protocol:{scheme}", [host] if host else [])
            continue

        try:
            parsed = urlsplit(line)
            host = parsed.hostname.lower().rstrip(".") if parsed.hostname else ""
            port = parsed.port
        except ValueError:
            _record_drop("malformed_uri", [])
            continue

        if not host:
            _record_drop("missing_host", [])
            continue

        raw_qs = parse_qs(parsed.query, keep_blank_values=True)
        params = {k.lower(): (v[0] if v else "") for k, v in raw_qs.items()}
        remark = unquote(parsed.fragment or "")
        stars, remark_cc, remark_prov, cleaned_remark = _parse_remark(remark)

        ex_meta = exit_index.get((host, port)) or exit_index.get((host, None))
        exit_cc = (ex_meta.exit_country if ex_meta and ex_meta.exit_country else remark_cc).upper()
        exit_prov = ex_meta.exit_provider if ex_meta and ex_meta.exit_provider else remark_prov
        exit_asn = ex_meta.exit_asn if ex_meta else None
        exit_ip_str = ex_meta.exit_ip if ex_meta else None

        drop_reason: str | None = None
        bad_bl_keys: list[str] = [host]
        warnings: list[str] = []

        # 1. TLS / insecure / transport checks
        for insecure_key in ("allowinsecure", "allow_insecure", "skip-cert-verify", "insecure"):
            if params.get(insecure_key, "").strip().lower() in {"1", "true", "yes"}:
                drop_reason = "allow_insecure"
                break

        transport = params.get("type", params.get("net", "raw")).strip().lower() or "raw"
        security = params.get("security", "none").strip().lower() or "none"

        if drop_reason is None and transport in {"ws", "websocket"}:
            drop_reason = "ws_transport"
        if drop_reason is None and security not in {"reality", "tls"}:
            drop_reason = f"unencrypted_security:{security}"

        # 2. Exit metadata checks (country, unknown, blocked provider, exit IP)
        if drop_reason is None:
            if not exit_cc or exit_cc in {"XX", "ZZ", "UNKNOWN"}:
                drop_reason = "unknown_exit"
            elif exit_cc in blocked_countries:
                drop_reason = f"blocked_exit_country:{exit_cc}"
            else:
                prov_low = exit_prov.lower()
                for sub in blocked_prov_subs:
                    if sub in prov_low:
                        drop_reason = f"blocked_exit_provider:{sub}"
                        break

        if drop_reason is None and exit_ip_str:
            try:
                ex_ip_obj = ipaddress.ip_address(exit_ip_str)
                if _is_non_global(ex_ip_obj):
                    drop_reason = "non_global_exit_ip"
                elif intel.spamhaus_drop.contains(ex_ip_obj):
                    drop_reason = "exit_spamhaus_drop"
                elif intel.firehol_level1.contains(ex_ip_obj):
                    drop_reason = "exit_firehol_level1"
                else:
                    asn_row = intel.iptoasn.lookup(ex_ip_obj)
                    geo_cc = intel.sapics_country.lookup(ex_ip_obj) or ""
                    ex_asn_val = asn_row[0] if asn_row else 0
                    ex_asn_cc = asn_row[1] if asn_row else ""
                    ex_as_name = asn_row[2] if asn_row else ""
                    if ex_asn_val in intel.spamhaus_asndrop:
                        drop_reason = f"exit_spamhaus_asndrop:AS{ex_asn_val}"
                    elif ex_asn_val in blocked_asns:
                        drop_reason = f"exit_blocked_asn:AS{ex_asn_val}"
                    elif ex_asn_cc in blocked_countries or geo_cc in blocked_countries:
                        drop_reason = f"exit_ip_blocked_country:{ex_asn_cc or geo_cc}"
                    elif ex_as_name and any(sub in ex_as_name.lower() for sub in blocked_prov_subs):
                        drop_reason = "exit_blocked_as_org"
            except ValueError:
                pass

        # 3. Entry host / domain / DNS / entry IP checks
        is_domain = False
        resolved_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        if drop_reason is None:
            try:
                resolved_ips = [ipaddress.ip_address(host)]
            except ValueError:
                is_domain = True
                tld = host.rsplit(".", 1)[-1] if "." in host else ""
                if tld in denylisted_tlds:
                    drop_reason = f"denylisted_tld:.{tld}"
                else:
                    matched_sfx = _match_suffix(host, denylisted_suffixes)
                    if matched_sfx:
                        drop_reason = f"denylisted_domain:{matched_sfx}"
                    else:
                        if drop_domains:
                            drop_reason = "toggle_drop_domains"
                        else:
                            warnings.append("dom")
                        resolved_ips = _resolve_dns_all(host, dns_cache)
                        if not resolved_ips and drop_reason is None:
                            if drop_unverified:
                                drop_reason = "toggle_drop_unverified_dns"
                            else:
                                warnings.append("unverified")

        if drop_reason is None and resolved_ips:
            entry_unverified = False
            entry_proxy_hit = False
            for ip_obj in resolved_ips:
                if _is_non_global(ip_obj):
                    drop_reason = "non_global_entry_ip"
                    break
                if intel.spamhaus_drop.contains(ip_obj):
                    drop_reason = "entry_spamhaus_drop"
                    bad_bl_keys.append(str(ip_obj))
                    break
                if intel.firehol_level1.contains(ip_obj):
                    drop_reason = "entry_firehol_level1"
                    bad_bl_keys.append(str(ip_obj))
                    break

                asn_row = intel.iptoasn.lookup(ip_obj)
                geo_cc = intel.sapics_country.lookup(ip_obj) or ""
                entry_asn = asn_row[0] if asn_row else 0
                asn_cc = asn_row[1] if asn_row else ""
                as_name = asn_row[2] if asn_row else ""

                if entry_asn in intel.spamhaus_asndrop:
                    drop_reason = f"entry_spamhaus_asndrop:AS{entry_asn}"
                    bad_bl_keys.append(str(ip_obj))
                    break
                if entry_asn in blocked_asns:
                    drop_reason = f"entry_blocked_asn:AS{entry_asn}"
                    bad_bl_keys.append(str(ip_obj))
                    break
                if asn_cc in blocked_countries or geo_cc in blocked_countries:
                    drop_reason = f"entry_blocked_country:{asn_cc or geo_cc}"
                    bad_bl_keys.append(str(ip_obj))
                    break
                if as_name and any(sub in as_name.lower() for sub in blocked_prov_subs):
                    drop_reason = "entry_blocked_as_org"
                    bad_bl_keys.append(str(ip_obj))
                    break

                effective_cc = geo_cc or asn_cc
                if entry_asn <= 0 or not effective_cc:
                    entry_unverified = True
                else:
                    c_entry = _COUNTRY_TO_CONTINENT.get(effective_cc)
                    c_exit = _COUNTRY_TO_CONTINENT.get(exit_cc)
                    if (
                        c_entry
                        and c_exit
                        and c_entry != c_exit
                        and not _same_operator(as_name, entry_asn, exit_prov, exit_asn)
                    ):
                        drop_reason = f"cross_continent_mismatch:{effective_cc}->{exit_cc}"
                        break

                if intel.firehol_proxies.contains(ip_obj) or entry_asn in proxy_heavy_asns:
                    entry_proxy_hit = True

            if drop_reason is None:
                if entry_proxy_hit:
                    if drop_proxy_lists:
                        drop_reason = "toggle_drop_proxy_lists"
                    else:
                        warnings.append("proxy")
                if entry_unverified and "unverified" not in warnings:
                    if drop_unverified:
                        drop_reason = "toggle_drop_unverified_lookup"
                    else:
                        warnings.append("unverified")

        # 4. Remaining toggleable warnings
        if drop_reason is None and transport == "grpc":
            if drop_grpc:
                drop_reason = "toggle_drop_grpc"
            else:
                warnings.append("grpc")

        if drop_reason is None and not is_domain and security == "tls":
            if drop_bare_ip_tls:
                drop_reason = "toggle_drop_bare_ip_tls"
            else:
                warnings.append("tls-ip")

        if drop_reason is None and (port is None or port not in allowed_ports):
            if drop_nonstandard_ports:
                drop_reason = "toggle_drop_nonstandard_ports"
            else:
                warnings.append("port")

        if drop_reason is not None:
            _record_drop(drop_reason, bad_bl_keys)
            continue

        # Deduplicate tags while keeping deterministic order
        ordered_tags = list(dict.fromkeys(warnings))
        for tag in ordered_tags:
            warning_tag_counts[tag] = warning_tag_counts.get(tag, 0) + 1

        if ordered_tags:
            new_remark = _inject_warning_in_remark(cleaned_remark, ordered_tags)
            base_uri = line.split("#", 1)[0]
            out_uri = f"{base_uri}#{quote(new_remark, safe='')}"
        else:
            out_uri = line

        survivors.append(
            _CandidateRow(
                orig_idx=idx,
                uri=out_uri,
                stars=stars,
                exit_cc=exit_cc,
                exit_provider=exit_prov,
                warnings=ordered_tags,
            )
        )

    # 5. Cap at max_per_country_provider (prefer unwarned, then highest stars)
    groups: dict[tuple[str, str], list[_CandidateRow]] = {}
    for row in survivors:
        prov_key = re.sub(r"\s+", " ", row.exit_provider.strip().lower())
        groups.setdefault((row.exit_cc, prov_key), []).append(row)

    kept_indices: set[int] = set()
    cap_pruned_count = 0
    for grp in groups.values():
        grp.sort(key=lambda r: (len(r.warnings) > 0, -r.stars, r.orig_idx))
        for kept in grp[:max_per_group]:
            kept_indices.add(kept.orig_idx)
        cap_pruned_count += max(0, len(grp) - max_per_group)

    final_rows = [row for row in survivors if row.orig_idx in kept_indices]
    final_rows.sort(key=lambda r: r.orig_idx)
    warned_count = sum(1 for row in final_rows if row.warnings)

    # 6. Write filtered output atomically
    output_text = "\n".join(row.uri for row in final_rows) + ("\n" if final_rows else "")
    if was_base64 and final_rows:
        output_text = base64.b64encode(output_text.encode("utf-8")).decode("ascii") + "\n"
    tmp_out = candidate_file.with_suffix(".tmp")
    tmp_out.write_text(output_text, encoding="utf-8", newline="\n")
    tmp_out.replace(candidate_file)

    # 7. Append hard-drops to blacklist.txt (run_ci.py diffs this into blacklist_additions.txt)
    existing_raw = blacklist_file.read_text(encoding="utf-8", errors="ignore") if blacklist_file.is_file() else ""
    existing_keys = {
        ln.split("#", 1)[0].strip().lower().strip("[]")
        for ln in existing_raw.splitlines()
        if ln.split("#", 1)[0].strip()
    }
    to_append: list[str] = []
    for key_raw, reason in blacklist_entries:
        norm = key_raw.strip().lower().strip("[]")
        if norm and norm not in existing_keys:
            existing_keys.add(norm)
            to_append.append(f"{norm} # hygiene: {reason}")

    if to_append:
        blacklist_file.parent.mkdir(parents=True, exist_ok=True)
        prefix = "\n" if (existing_raw and not existing_raw.endswith("\n")) else ""
        with blacklist_file.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(prefix + "\n".join(to_append) + "\n")

    return HygieneFilterResult(
        input_count=len(lines),
        hard_dropped_count=hard_dropped_count,
        warned_count=warned_count,
        cap_pruned_count=cap_pruned_count,
        surviving_count=len(final_rows),
        blacklist_added_count=len(to_append),
        hard_drop_reasons=hard_drop_reasons,
        warning_tag_counts=warning_tag_counts,
    )
