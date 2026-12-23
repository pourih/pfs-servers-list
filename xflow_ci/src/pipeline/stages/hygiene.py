"""Native hygiene stage: threat-intel filtering, proxy warning tagging, and cluster capping."""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from hygiene_filter import (
    _append_blacklist,
    _bump,
    _ip_subnet_bucket,
    _is_ip_literal,
    _parse_proxy_uri,
    _resolve_hosts,
    _should_blacklist,
    ensure_intel_feeds,
    load_hygiene_rules,
)
from src.events.models import StageDiagnostic
from src.pipeline.base import Stage, register_stage
from src.pipeline.context import NodeCandidate, PipelineContext

logger = logging.getLogger(__name__)


@register_stage("hygiene")
class HygieneStage(Stage):
    """Runs IP-intel reputation checks, internal warning tags, and ASN+City/credential caps."""

    stage_name = "hygiene"

    def __init__(
        self,
        rules_path: str = "data/hygiene_rules.yaml",
        **extra_params: Any,
    ) -> None:
        super().__init__(**extra_params)
        self.rules_path = rules_path

    def _resolve_rules_path(self) -> Path:
        p = Path(self.rules_path)
        if p.is_file():
            return p
        xflow_root = Path(__file__).resolve().parents[3]
        candidate = xflow_root / self.rules_path
        return candidate if candidate.is_file() else p

    async def execute(self, ctx: PipelineContext) -> PipelineContext:
        if not ctx.candidates:
            return ctx

        rules_file = self._resolve_rules_path()
        rules = load_hygiene_rules(rules_file)
        intel = ensure_intel_feeds(rules, log=logger.info)

        hosts_to_resolve: set[str] = set()
        parsed_map: dict[int, Any] = {}
        for idx, cand in enumerate(ctx.candidates):
            parsed = _parse_proxy_uri(cand.node.raw_uri, idx)
            if parsed is not None:
                parsed_map[idx] = parsed
                hosts_to_resolve.add(parsed.host)

        resolved_map = _resolve_hosts(hosts_to_resolve)

        survivors: list[tuple[int, NodeCandidate, Any]] = []
        new_blacklist_entries: list[str] = []
        hard_drop_reasons: dict[str, int] = {}
        warning_tag_counts: dict[str, int] = {}
        hard_dropped = 0
        cap_pruned = 0
        warned = 0

        for idx, cand in enumerate(ctx.candidates):
            parsed = parsed_map.get(idx)
            if parsed is None:
                hard_dropped += 1
                _bump(hard_drop_reasons, "unparseable_uri")
                continue

            hard_reason = ""
            warnings: set[str] = set()
            host_lit = _is_ip_literal(parsed.host)
            is_domain = host_lit is None
            resolved_ips = resolved_map.get(parsed.host, [])

            if is_domain:
                warnings.add("dom")
                host_l = parsed.host.lower().rstrip(".")
                tld = host_l.rsplit(".", 1)[-1] if "." in host_l else ""
                if tld and tld in rules.denylisted_tlds:
                    hard_reason = "denylisted_tld"
                elif any(host_l == s or host_l.endswith("." + s) for s in rules.denylisted_domain_suffixes):
                    hard_reason = "denylisted_domain_suffix"
                elif rules.drop_domains:
                    hard_reason = "toggle_drop_domains"

            if not hard_reason and parsed.transport == "grpc":
                warnings.add("grpc")
                if rules.drop_grpc:
                    hard_reason = "toggle_drop_grpc"

            if not hard_reason and host_lit is not None and parsed.security == "tls" and not parsed.sni:
                warnings.add("tls-ip")
                if rules.drop_bare_ip_tls:
                    hard_reason = "toggle_drop_bare_ip_tls"

            if not hard_reason and parsed.port is not None and parsed.port not in rules.allowed_ports:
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
                    entry_asn = asn_info[0] if asn_info else None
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

            # 2. Exit IP checks
            exit_ip = (cand.exit_ip or "").strip()
            exit_cc = (cand.country_code or "").strip().upper()
            exit_city = (cand.exit_city or "").strip()
            exit_provider = (cand.isp or "").strip()
            exit_asn: int | None = None
            exit_cluster = ""

            if not exit_ip:
                warnings.add("unverified")
                if not hard_reason and rules.drop_unverified:
                    hard_reason = "toggle_drop_unverified"
            else:
                exit_cluster = _ip_subnet_bucket(exit_ip)
                ex_ip_obj = _is_ip_literal(exit_ip)
                if ex_ip_obj is not None:
                    asn_info = intel.iptoasn.lookup(ex_ip_obj)
                    if asn_info:
                        exit_asn = asn_info[0]
                        if not exit_provider:
                            exit_provider = asn_info[2]
                        if not exit_cc:
                            exit_cc = str(asn_info[1]).upper()
                    if not exit_cc:
                        cc_lookup = intel.sapics_country.lookup(ex_ip_obj)
                        if cc_lookup:
                            exit_cc = str(cc_lookup).upper()

                    if not hard_reason:
                        if intel.spamhaus_drop.contains(ex_ip_obj):
                            hard_reason = "exit_spamhaus_drop"
                        elif intel.firehol_level1.contains(ex_ip_obj):
                            hard_reason = "exit_firehol_level1"
                        elif intel.firehol_level2.contains(ex_ip_obj):
                            hard_reason = "exit_firehol_level2"
                        elif intel.abuseipdb_s100_30d.contains(ex_ip_obj):
                            hard_reason = "exit_abuseipdb_s100_30d"
                        elif exit_asn is not None and exit_asn in intel.spamhaus_asndrop:
                            hard_reason = "exit_spamhaus_asndrop"
                        elif exit_asn is not None and exit_asn in rules.blocked_asns:
                            hard_reason = "exit_blocked_asn"
                        elif exit_cc and exit_cc in rules.blocked_countries:
                            hard_reason = "exit_blocked_country"
                        elif exit_provider and any(
                            sub in exit_provider.lower() for sub in rules.blocked_provider_substrings
                        ):
                            hard_reason = "exit_blocked_provider"

                    exit_proxy_hit = (
                        intel.firehol_proxies.contains(ex_ip_obj)
                        or (exit_asn is not None and exit_asn in rules.proxy_heavy_asns)
                        or intel.proxy_heavy_cidrs.contains(ex_ip_obj)
                    )
                    if exit_proxy_hit:
                        warnings.add("proxy")
                        if not hard_reason and rules.drop_proxy_lists:
                            hard_reason = "toggle_drop_proxy_lists"

            if hard_reason:
                hard_dropped += 1
                cand.is_dead = True
                _bump(hard_drop_reasons, hard_reason)
                if _should_blacklist(hard_reason, rules.blacklist_hard_reasons):
                    new_blacklist_entries.append(cand.node.raw_uri.split("#", 1)[0])
                continue

            cand.country_code = exit_cc or cand.country_code
            cand.exit_city = exit_city or cand.exit_city
            cand.isp = exit_provider or cand.isp
            cand.hygiene_warnings = tuple(sorted(warnings))
            if cand.hygiene_warnings:
                warned += 1
                for tag in cand.hygiene_warnings:
                    _bump(warning_tag_counts, tag)

            parsed.exit_cc = exit_cc
            parsed.exit_city = exit_city
            parsed.exit_asn = exit_asn
            parsed.exit_provider = exit_provider
            parsed.exit_cluster_key = exit_cluster
            if parsed.cred_id and parsed.port is not None:
                parsed.credential_cluster_key = f"{parsed.port}:{parsed.cred_id}:{parsed.sni}"

            survivors.append((idx, cand, parsed))

        # Cluster capping: unwarned first, then highest score, then original order.
        survivors.sort(
            key=lambda t: (
                "proxy" in t[1].hygiene_warnings or "unverified" in t[1].hygiene_warnings,
                -(t[1].cumulative_score or 0),
                t[0],
            )
        )
        kept: list[NodeCandidate] = []
        asn_city_counts: dict[tuple[str, str], int] = {}
        asn_global_counts: dict[str, int] = {}
        cred_counts: dict[str, int] = {}
        cc_prov_counts: dict[tuple[str, str], int] = {}

        for _, cand, parsed in survivors:
            pruned_reason = ""
            asn_key = str(parsed.exit_asn) if parsed.exit_asn is not None else (parsed.exit_provider.lower() or "unknown")
            city_key = parsed.exit_city.strip().lower() or parsed.exit_cluster_key or parsed.exit_cc.lower() or "unknown"

            if rules.max_per_asn_city > 0 and asn_city_counts.get((asn_key, city_key), 0) >= rules.max_per_asn_city:
                pruned_reason = "cap_asn_city"
            elif rules.max_per_asn_global > 0 and asn_global_counts.get(asn_key, 0) >= rules.max_per_asn_global:
                pruned_reason = "cap_asn_global"
            elif (
                rules.max_per_credential_cluster > 0
                and parsed.credential_cluster_key
                and cred_counts.get(parsed.credential_cluster_key, 0) >= rules.max_per_credential_cluster
            ):
                pruned_reason = "cap_credential_cluster"
            elif rules.max_per_country_provider > 0:
                prov_key = parsed.exit_provider.strip().lower() or asn_key
                cc_prov_key = (parsed.exit_cc or "XX", prov_key)
                if cc_prov_counts.get(cc_prov_key, 0) >= rules.max_per_country_provider:
                    pruned_reason = "cap_country_provider"

            if pruned_reason:
                cap_pruned += 1
                _bump(hard_drop_reasons, pruned_reason)
                continue

            kept.append(cand)
            if rules.max_per_asn_city > 0:
                asn_city_counts[(asn_key, city_key)] = asn_city_counts.get((asn_key, city_key), 0) + 1
            if rules.max_per_asn_global > 0:
                asn_global_counts[asn_key] = asn_global_counts.get(asn_key, 0) + 1
            if rules.max_per_credential_cluster > 0 and parsed.credential_cluster_key:
                cred_counts[parsed.credential_cluster_key] = cred_counts.get(parsed.credential_cluster_key, 0) + 1
            if rules.max_per_country_provider > 0:
                prov_key = parsed.exit_provider.strip().lower() or asn_key
                cc_prov_key = (parsed.exit_cc or "XX", prov_key)
                cc_prov_counts[cc_prov_key] = cc_prov_counts.get(cc_prov_key, 0) + 1

        blacklist_added = 0
        if new_blacklist_entries:
            blacklist_added = _append_blacklist(Path(ctx.config.paths.blacklist_file), new_blacklist_entries)

        ctx.metadata["hygiene_hard_dropped"] = hard_dropped
        ctx.metadata["hygiene_cap_pruned"] = cap_pruned
        ctx.metadata["hygiene_warned"] = warned
        ctx.metadata["hygiene_blacklist_added"] = blacklist_added
        ctx.metadata["hygiene_hard_drop_reasons"] = hard_drop_reasons
        ctx.metadata["hygiene_warning_tag_counts"] = warning_tag_counts

        ctx.event_bus.publish(StageDiagnostic(
            stage_name=self.stage_name,
            severity="info",
            title="Hygiene Stage Complete",
            detail=(
                f"{len(ctx.candidates)} -> {len(kept)} "
                f"(hard_dropped={hard_dropped}, cap_pruned={cap_pruned}, "
                f"warned={warned}, blacklist_added={blacklist_added})"
            ),
            affected_count=hard_dropped + cap_pruned,
        ))

        ctx.candidates = kept
        return ctx
