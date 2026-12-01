"""Terminal capability detection, dark/light-safe semantic theming, and ASCII/Unicode fallbacks."""
from __future__ import annotations

from dataclasses import dataclass
import os
import sys
from typing import Mapping
from rich import box
from rich.console import Console
from rich.theme import Theme

XRAYFLOW_THEME = Theme(
    {
        "brand": "bold cyan",
        "stage": "bold blue",
        "pass": "bold green",
        "ok": "green",
        "fail": "bold red",
        "warn": "bold yellow",
        "metric": "cyan",
        "score": "magenta",
        "proto": "blue",
        "detail": "dim",
        "cause": "yellow",
        "hint": "cyan",
        "border": "blue",
        "header": "bold cyan",
        "title": "bold yellow",
    }
)


@dataclass(frozen=True)
class Glyphs:
    """Geometric status indicators and framing characters for Unicode or pure ASCII consoles."""

    bullet: str
    arrow: str
    stage_mark: str
    check: str
    cross: str
    warn: str
    round_start: str
    round_pipe: str
    round_end: str
    rule: str
    sep: str
    box_style: box.Box


UNICODE_GLYPHS = Glyphs(
    bullet="●",
    arrow="->",
    stage_mark="▸",
    check="✓",
    cross="✗",
    warn="▲",
    round_start="╭─",
    round_pipe="│ ",
    round_end="╰─",
    rule="─",
    sep="|",
    box_style=box.ROUNDED,
)

ASCII_GLYPHS = Glyphs(
    bullet="*",
    arrow="->",
    stage_mark=">",
    check="+",
    cross="x",
    warn="!",
    round_start="+-",
    round_pipe="| ",
    round_end="+-",
    rule="-",
    sep="|",
    box_style=box.ASCII,
)


@dataclass(frozen=True)
class TerminalCapabilities:
    """Resolved runtime capabilities controlling ANSI colors, animations, Unicode, and layout width."""

    width: int
    is_tty: bool
    no_color: bool
    is_dumb: bool
    is_utf8: bool
    live_progress: bool
    glyphs: Glyphs


def is_no_color_env(environ: Mapping[str, str] | None = None) -> bool:
    """Return True if NO_COLOR is set to a non-empty value per no-color.org."""
    env = environ if environ is not None else os.environ
    return bool(env.get("NO_COLOR", ""))


def is_dumb_term_env(environ: Mapping[str, str] | None = None) -> bool:
    """Return True if TERM is set to dumb or unknown."""
    env = environ if environ is not None else os.environ
    return env.get("TERM", "").strip().lower() in ("dumb", "unknown")


def can_encode_unicode(encoding: str | None) -> bool:
    """Verify whether the target stream encoding handles UTF-8 box-drawing and geometric glyphs."""
    enc = (encoding or "utf-8").strip().lower()
    if "utf" in enc:
        return True
    try:
        "✓✗▸●╭─│╰".encode(enc)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


def is_ci_env(environ: Mapping[str, str] | None = None) -> bool:
    """Return True when executing inside GitHub Actions or another CI runner."""
    env = environ if environ is not None else os.environ
    return (
        env.get("GITHUB_ACTIONS", "").strip().lower() == "true"
        or env.get("CI", "").strip().lower() == "true"
    )


def detect_capabilities(
    console: Console,
    environ: Mapping[str, str] | None = None,
) -> TerminalCapabilities:
    """Inspect console stream and environment to determine safe rendering capabilities."""
    env = environ if environ is not None else os.environ
    no_color = is_no_color_env(env) or bool(console.no_color)
    is_dumb = is_dumb_term_env(env) or bool(console.is_dumb_terminal)
    is_ci = is_ci_env(env)
    is_tty = bool(console.is_terminal) and not is_ci
    is_utf8 = can_encode_unicode(getattr(console, "encoding", None))
    live_progress = is_tty and not is_dumb
    width = max(40, int(console.width or 100))
    glyphs = UNICODE_GLYPHS if is_utf8 else ASCII_GLYPHS

    return TerminalCapabilities(
        width=width,
        is_tty=is_tty,
        no_color=no_color,
        is_dumb=is_dumb,
        is_utf8=is_utf8,
        live_progress=live_progress,
        glyphs=glyphs,
    )


def configure_console_encoding() -> None:
    """Ensure UTF-8 line buffering/encoding on POSIX CI streams when supported."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def create_console(
    stderr: bool = False,
    environ: Mapping[str, str] | None = None,
    width: int | None = None,
) -> Console:
    """Create a Rich Console configured for dark/light themes, CI runners, NO_COLOR, and TERM=dumb."""
    env = environ if environ is not None else os.environ
    no_color = is_no_color_env(env)
    is_dumb = is_dumb_term_env(env)
    is_ci = is_ci_env(env)
    resolved_width = width if width is not None else (110 if is_ci else None)
    kwargs: dict[str, object] = {
        "theme": XRAYFLOW_THEME,
        "stderr": stderr,
        "no_color": no_color or is_dumb,
        "highlight": False,
        "soft_wrap": False,
    }
    if is_dumb:
        kwargs["color_system"] = None
    if resolved_width is not None:
        kwargs["width"] = resolved_width
    return Console(**kwargs)
