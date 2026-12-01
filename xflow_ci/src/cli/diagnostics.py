"""Structured error diagnosis mapping raw technical failures to plain causes and remediation hints."""
from __future__ import annotations

from dataclasses import dataclass
import sqlite3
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


_EXC_MAP: tuple[tuple[type[BaseException], str, str, str], ...] = (
    (
        PermissionError,
        "Filesystem or execution permission denied",
        "The process lacks permission to execute the Xray binary or write to the target path.",
        "Ensure bin/xray has +x permissions (chmod +x bin/xray) and that the drive is not mounted noexec.",
    ),
    (
        yaml.YAMLError,
        "Invalid YAML syntax",
        "A configuration or workflow YAML file contains malformed indentation, quotes, or syntax.",
        "Validate the YAML file syntax (check colons, list dashes, and indentation) and re-run.",
    ),
    (
        ValidationError,
        "Configuration or workflow schema validation failed",
        "One or more fields in config.yaml or the workflow YAML do not match expected types or structure.",
        "Check field names and value types against config.yaml and workflows/*.yaml presets.",
    ),
    (
        sqlite3.Error,
        "SQLite database operation failed",
        "The SQLite database is locked, corrupted, or resides in an unwritable directory.",
        "Close other running XrayFlow instances, verify paths.database_path permissions, or inspect disk space.",
    ),
)

_ERROR_RULES: tuple[tuple[tuple[str, ...], str, str], ...] = (
    (
        ("address already in use", "bind:", "free local ports"),
        "A local SOCKS5 port in the configured batch range is already bound by another process.",
        "Stop stale xray processes holding ports >= base_socks_port, or raise xray.base_socks_port in config.yaml.",
    ),
    (
        ("xray exited prematurely", "return code"),
        "The Xray core subprocess rejected the generated batch configuration or failed to initialize.",
        "Check the [Xray Output] excerpt above for invalid inbound/outbound parameters and ensure filter.require_valid_xray is enabled.",
    ),
    (
        ("waiting for xray port",),
        "Xray core did not open its local SOCKS5 port within xray.startup_timeout_sec.",
        "Increase xray.startup_timeout_sec in config.yaml or lower stage batch_size.",
    ),
    (
        ("failed to acquire xray core binary",),
        "Automated Xray release download from GitHub failed due to network, TLS, or API rate limits.",
        "Check internet/proxy connectivity or manually place the Xray executable inside paths.bin_dir.",
    ),
    (
        ("http 401", "http 403", "unauthorized", "forbidden"),
        "The remote endpoint rejected the request due to missing credentials, expired token, or WAF block.",
        "Verify subscription URLs, upstream credentials, or API token permissions.",
    ),
    (
        ("http 429", "rate limit"),
        "Upstream API or subscription endpoint throttled requests due to high concurrency.",
        "Lower stage concurrency or increase timeout_sec in the workflow YAML.",
    ),
    (
        ("timeout", "timed out"),
        "The upstream target or proxy tunnel did not respond within the configured deadline.",
        "Check network reachability or increase timeout_sec in the stage parameters.",
    ),
    (
        ("noexec", "permission denied"),
        "Execution or file write was blocked by OS permissions or a noexec mount option.",
        "Move bin_dir to an executable filesystem and verify read/write permissions.",
    ),
)

_NODE_FAILURE_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("timeout", ("timeout", "timed out")),
    ("http_err", ("http ",)),
    ("banned", ("banned",)),
    ("mismatch", ("mismatch",)),
    ("google_bad", ("captcha", "google blocked")),
    ("rotating", ("rotating",)),
    ("ipv6", ("ipv6",)),
    ("unresolved", ("unreachable", "unresolved")),
    ("batch_err", ("batch startup",)),
)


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

    for exc_cls, summary, cause, hint in _EXC_MAP:
        if isinstance(exc, exc_cls):
            return DiagnosticReport(summary=summary, raw_error=raw, cause=cause, hint=hint)

    if isinstance(exc, KeyError) and "is not registered" in str(exc):
        return DiagnosticReport(
            summary="Unknown pipeline stage in workflow",
            raw_error=raw,
            cause="The workflow YAML references a stage name that is not registered in STAGE_REGISTRY.",
            hint="Use a registered stage (ingest, filter, source_scorer, batch_ping, geo_lookup, ip_stability, greynoise_filter, speed_tournament, physics_diagnostic, remark, export).",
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

    for needles, cause, hint in _ERROR_RULES:
        if any(n in lower for n in needles):
            if needles == ("waiting for xray port",) and "timed out after" not in lower:
                continue
            return DiagnosticReport(summary=summary, raw_error=redacted, cause=cause, hint=hint)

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
    if "greynoise" in lower and ("malicious" in lower or "vpn" in lower or "trust" in lower or "scanning" in lower or "botnet" in lower):
        return "dirty", clean
    for tag, needles in _NODE_FAILURE_RULES:
        if any(n in lower for n in needles):
            return tag, clean
    return "error", clean
