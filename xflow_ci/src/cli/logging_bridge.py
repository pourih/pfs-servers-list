"""UI-safe Python logging bridge preventing raw stderr interleaving and third-party noise."""
from __future__ import annotations

import contextlib
import logging
from typing import Iterator
from rich.console import Console

from src.cli.capabilities import detect_capabilities
from src.cli.redaction import redact_text

THIRD_PARTY_LOGGERS = ("httpx", "httpcore", "urllib3", "asyncio")


class RedactingConsoleHandler(logging.Handler):
    """Logging handler that redacts secrets and prints safely through a Rich Console."""

    def __init__(self, console: Console, level: int = logging.WARNING) -> None:
        super().__init__(level=level)
        self.console = console
        self.caps = detect_capabilities(console)

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = redact_text(self.format(record))
            if record.levelno >= logging.ERROR:
                badge = f"[{self.caps.glyphs.cross} {record.levelname}]"
                style = "bold red"
            elif record.levelno >= logging.WARNING:
                badge = f"[{self.caps.glyphs.warn} {record.levelname}]"
                style = "bold yellow"
            else:
                badge = f"[{self.caps.glyphs.bullet} {record.levelname}]"
                style = "dim"
            self.console.print(f"  [{style}]{badge}[/{style}] [dim]{record.name}:[/dim] {msg}")
        except Exception:
            self.handleError(record)


@contextlib.contextmanager
def cli_logging_bridge(
    console: Console,
    err_console: Console | None = None,
) -> Iterator[None]:
    """
    Temporarily attach a redacting console log handler for uncaptured WARNING/ERROR records
    and clamp noisy third-party HTTP loggers to WARNING during CLI workflow runs.
    """
    caps = detect_capabilities(console)
    # On live TTY terminals, route through the main console so Rich Progress keeps cursor hygiene;
    # on non-TTY / dumb pipes, send uncaptured warnings/errors cleanly to stderr.
    target_console = console if caps.live_progress else (err_console or console)
    handler = RedactingConsoleHandler(target_console, level=logging.WARNING)
    handler.setFormatter(logging.Formatter("%(message)s"))

    root_logger = logging.getLogger()
    prev_root_level = root_logger.level
    prev_handlers = list(root_logger.handlers)

    prev_third_party: dict[str, int] = {}
    for name in THIRD_PARTY_LOGGERS:
        lg = logging.getLogger(name)
        prev_third_party[name] = lg.level
        lg.setLevel(logging.WARNING)

    # Keep application loggers at WARNING during CLI presentation so structured EventBus
    # records handle verbose telemetry without duplicate log lines.
    xray_logger = logging.getLogger("xrayflow")
    src_logger = logging.getLogger("src")
    prev_xray_level = xray_logger.level
    prev_src_level = src_logger.level

    root_logger.addHandler(handler)
    if root_logger.level == logging.NOTSET or root_logger.level < logging.WARNING:
        root_logger.setLevel(logging.WARNING)
    xray_logger.setLevel(logging.WARNING)
    src_logger.setLevel(logging.WARNING)

    try:
        yield
    finally:
        root_logger.removeHandler(handler)
        for h in prev_handlers:
            if h not in root_logger.handlers:
                root_logger.addHandler(h)
        root_logger.setLevel(prev_root_level)
        xray_logger.setLevel(prev_xray_level)
        src_logger.setLevel(prev_src_level)
        for name, level in prev_third_party.items():
            logging.getLogger(name).setLevel(level)
