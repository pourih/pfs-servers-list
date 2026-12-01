"""CLI entrypoints, CI event subscribers, redaction, and console reporting."""
from src.cli.capabilities import TerminalCapabilities, configure_console_encoding, create_console, detect_capabilities, is_ci_env
from src.cli.diagnostics import DiagnosticReport, diagnose_error_text, diagnose_exception
from src.cli.presenter import (
    CIEventSubscriber,
    RichEventSubscriber,
    build_github_step_summary_markdown,
    write_github_step_summary,
)
from src.cli.redaction import mask_secret, redact_proxy_uri, redact_text, redact_url

__all__ = [
    "CIEventSubscriber",
    "RichEventSubscriber",
    "TerminalCapabilities",
    "build_github_step_summary_markdown",
    "configure_console_encoding",
    "create_console",
    "detect_capabilities",
    "is_ci_env",
    "write_github_step_summary",
    "DiagnosticReport",
    "diagnose_error_text",
    "diagnose_exception",
    "mask_secret",
    "redact_proxy_uri",
    "redact_url",
    "redact_text",
]
