"""Structured error diagnosis mapping raw technical failures to plain causes and remediation hints."""
from __future__ import annotations

from dataclasses import dataclass
import sqlite3
from typing import Any
import yaml
from pydantic import ValidationError

from src.cli.redaction import redact_text


@dataclass(frozen=True)
class DiagnosticReport:
    """Actionable failure explanation pairing redacted raw chain with cause and remediation."""

    summary: str
    raw_error: str
    cause: str
    hint: str


def _format_exception_chain(exc: BaseException) -> str:
    """Flatten chained exceptions (__cause__ / __context__) into a readable single string."""
    parts: list[str] = []
    seen: set[int] = set()
    curr: BaseException | None = exc
    while curr is not None and id(curr) not in seen:
        seen.add(id(curr))
        parts.append(f"{type(curr).__name__}: {curr}")
        curr = curr.__cause__ or curr.__context__
    return redact_text(" <- ".join(parts))


def diagnose_exception(exc: BaseException, context: str = "") -> DiagnosticReport:
    """Convert any runtime or configuration exception into a structured DiagnosticReport."""
    raw = _format_exception_chain(exc)
    lower = raw.lower()

    if isinstance(exc, FileNotFoundError):
        if "workflow" in lower or "workflow" in context.lower():
            return DiagnosticReport(
                summary="Workflow file not found",
                raw_error=raw,
                cause="The specified workflow preset name or YAML file path could not be resolved.",
                hint="Run 'python3 xflow.py list' to inspect available presets, or pass a valid .yaml path.",
            )
        if "xray" in lower or "binary" in lower:
            return DiagnosticReport(
                summary="Xray core executable not found",
                raw_error=raw,
                cause="The Xray core binary was missing at the configured path and could not be located.",
                hint="Verify paths.bin_dir in config.yaml, place the xray binary in bin/, or allow GitHub download.",
            )
        return DiagnosticReport(
            summary="Required file or directory not found",
            raw_error=raw,
            cause="An input, configuration, or output path referenced by the command does not exist.",
            hint="Verify the file path in CLI arguments and config.yaml (paths.*), or create the missing input file.",
        )

    if isinstance(exc, PermissionError):
        return DiagnosticReport(
            summary="Filesystem or execution permission denied",
            raw_error=raw,
            cause="The process lacks permission to execute the Xray binary or write to the target path.",
            hint="Ensure bin/xray has +x permissions (chmod +x bin/xray) and that the drive is not mounted noexec.",
        )

    if isinstance(exc, yaml.YAMLError):
        return DiagnosticReport(
            summary="Invalid YAML syntax",
            raw_error=raw,
            cause="A configuration or workflow YAML file contains malformed indentation, quotes, or syntax.",
            hint="Validate the YAML file syntax (check colons, list dashes, and indentation) and re-run.",
        )

    if isinstance(exc, ValidationError):
        return DiagnosticReport(
            summary="Configuration or workflow schema validation failed",
            raw_error=raw,
            cause="One or more fields in config.yaml or the workflow YAML do not match expected types or structure.",
            hint="Check field names and value types against config.yaml and workflows/*.yaml presets.",
        )

    if isinstance(exc, KeyError) and "is not registered" in str(exc):
        return DiagnosticReport(
            summary="Unknown pipeline stage in workflow",
            raw_error=raw,
            cause="The workflow YAML references a stage name that is not registered in STAGE_REGISTRY.",
            hint="Use a registered stage (ingest, filter, source_scorer, batch_ping, geo_lookup, ip_stability, greynoise_filter, speed_tournament, physics_diagnostic, remark, export).",
        )

    if isinstance(exc, sqlite3.Error):
        return DiagnosticReport(
            summary="SQLite database operation failed",
            raw_error=raw,
            cause="The SQLite database is locked, corrupted, or resides in an unwritable directory.",
            hint="Close other running XrayFlow instances, verify paths.database_path permissions, or inspect disk space.",
        )

    return diagnose_error_text(raw, summary=f"{type(exc).__name__} in {context or 'execution'}")


def diagnose_error_text(error_text: str, summary: str = "Operation failed") -> DiagnosticReport:
    """Diagnose an error string (such as Xray batch startup errors or HTTP failures) into cause + hint."""
    redacted = redact_text(str(error_text or "Unknown error").strip())
    lower = redacted.lower()

    if (
        "unrecognized arguments" in lower
        or "invalid choice" in lower
        or "arguments are required" in lower
        or "expected one argument" in lower
        or "invalid cli" in summary.lower()
    ):
        return DiagnosticReport(
            summary=summary,
            raw_error=redacted,
            cause="The CLI command, subcommand, or flag syntax does not match XrayFlow's parser rules.",
            hint="Run 'python3 xflow.py --help' or '<subcommand> --help' and follow the valid examples below.",
        )

    if "address already in use" in lower or "bind:" in lower or "free local ports" in lower:
        return DiagnosticReport(
            summary=summary,
            raw_error=redacted,
            cause="A local SOCKS5 port in the configured batch range is already bound by another process.",
            hint="Stop stale xray processes holding ports >= base_socks_port, or raise xray.base_socks_port in config.yaml.",
        )

    if "xray exited prematurely" in lower or "return code" in lower:
        return DiagnosticReport(
            summary=summary,
            raw_error=redacted,
            cause="The Xray core subprocess rejected the generated batch configuration or failed to initialize.",
            hint="Check the [Xray Output] excerpt above for invalid inbound/outbound parameters and ensure filter.require_valid_xray is enabled.",
        )

    if "timed out after" in lower and "waiting for xray port" in lower:
        return DiagnosticReport(
            summary=summary,
            raw_error=redacted,
            cause="Xray core did not open its local SOCKS5 port within xray.startup_timeout_sec.",
            hint="Increase xray.startup_timeout_sec in config.yaml or lower stage batch_size.",
        )

    if "failed to acquire xray core binary" in lower:
        return DiagnosticReport(
            summary=summary,
            raw_error=redacted,
            cause="Automated Xray release download from GitHub failed due to network, TLS, or API rate limits.",
            hint="Check internet/proxy connectivity or manually place the Xray executable inside paths.bin_dir.",
        )

    if "http 401" in lower or "http 403" in lower or "unauthorized" in lower or "forbidden" in lower:
        return DiagnosticReport(
            summary=summary,
            raw_error=redacted,
            cause="The remote endpoint rejected the request due to missing credentials, expired token, or WAF block.",
            hint="Verify subscription URLs, upstream credentials, or API token permissions.",
        )

    if "http 429" in lower or "rate limit" in lower:
        return DiagnosticReport(
            summary=summary,
            raw_error=redacted,
            cause="Upstream API or subscription endpoint throttled requests due to high concurrency.",
            hint="Lower stage concurrency or increase timeout_sec in the workflow YAML.",
        )

    if "timeout" in lower or "timed out" in lower:
        return DiagnosticReport(
            summary=summary,
            raw_error=redacted,
            cause="The upstream target or proxy tunnel did not respond within the configured deadline.",
            hint="Check network reachability or increase timeout_sec in the stage parameters.",
        )

    if "noexec" in lower or "permission denied" in lower:
        return DiagnosticReport(
            summary=summary,
            raw_error=redacted,
            cause="Execution or file write was blocked by OS permissions or a noexec mount option.",
            hint="Move bin_dir to an executable filesystem and verify read/write permissions.",
        )

    return DiagnosticReport(
        summary=summary,
        raw_error=redacted,
        cause="The operation encountered an unexpected runtime or network failure.",
        hint="Inspect the raw error details above, verify config.yaml paths and network access, and retry.",
    )


def summarize_node_failure(reason: str | None) -> tuple[str, str]:
    """Return a compact (tag, detail) pair for routine Tier-2 per-node scrollback errors."""
    if not reason:
        return "failed", "probe returned no response"
    clean = redact_text(reason.strip())
    lower = clean.lower()
    if "timeout" in lower or "timed out" in lower:
        return "timeout", clean
    if "http " in lower:
        return "http_err", clean
    if "banned" in lower:
        return "banned", clean
    if "mismatch" in lower:
        return "mismatch", clean
    if "captcha" in lower or "google blocked" in lower:
        return "google_bad", clean
    if "rotating" in lower:
        return "rotating", clean
    if "ipv6" in lower:
        return "ipv6", clean
    if "greynoise" in lower and ("malicious" in lower or "vpn" in lower or "trust" in lower or "scanning" in lower or "botnet" in lower):
        return "dirty", clean
    if "unreachable" in lower or "unresolved" in lower:
        return "unresolved", clean
    if "batch startup" in lower:
        return "batch_err", clean
    return "error", clean
