"""CI-native non-TTY console presenter, GitHub Actions group/annotation emitter, and step summary writer."""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from src.cli.capabilities import (
    TerminalCapabilities,
    create_console,
    detect_capabilities,
)
from src.cli.diagnostics import (
    DiagnosticReport,
    diagnose_error_text,
    diagnose_exception,
    summarize_node_failure,
)
from src.cli.redaction import mask_secret, redact_text, redact_url
from src.events.bus import EventBus
from src.events.models import (
    BatchProgress,
    BinaryStatus,
    DiagnosticProgress,
    ExportProgress,
    FilterBreakdown,
    GeoProgress,
    GreyNoiseProgress,
    IngestProgress,
    NodeTested,
    PipelineFailed,
    RoundProgress,
    StabilityProgress,
    StageDiagnostic,
    StageFinished,
    StageStarted,
    SubrankProgress,
)
from src.pipeline.context import PipelineContext

logger = logging.getLogger(__name__)


def _gh_escape_data(text: str) -> str:
    """Escape percent, CR, and LF per GitHub Actions workflow command syntax."""
    return (
        text.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
    )


def _md_cell(value: str) -> str:
    """Sanitize a string for safe inline Markdown table rendering."""
    return value.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


class CIEventSubscriber:
    """
    EventBus subscriber tailored for non-TTY GitHub Actions log streams.

    Wraps each workflow stage inside ``::group::`` / ``::endgroup::``, emits
    redacted ``::warning::`` and ``::error::`` annotations, avoids transient spinner
    carriage-return redraws, and tracks metrics for ``$GITHUB_STEP_SUMMARY``.
    """

    def __init__(
        self,
        console: Console | None = None,
        err_console: Console | None = None,
        github_commands: bool = True,
    ) -> None:
        if console is None:
            self.console = create_console(stderr=False)
            self.err_console = err_console if err_console is not None else create_console(stderr=True)
        else:
            self.console = console
            self.err_console = err_console if err_console is not None else console

        self.github_commands = github_commands
        self.caps: TerminalCapabilities = detect_capabilities(self.console)
        self.err_caps: TerminalCapabilities = detect_capabilities(self.err_console)

        self._group_open: bool = False
        self._open_group_title: str = ""
        self._current_stage: str = ""
        self._current_stage_type: str = ""
        self._stage_total: int = 0
        self._stage_completed: int = 0
        self._current_round: int = 0
        self._round_active: bool = False
        self._pass_count: int = 0
        self._fail_count: int = 0

        self.stage_history: list[dict[str, Any]] = []
        self.filter_breakdowns: list[dict[str, Any]] = []
        self.warnings: list[str] = []
        self.errors: list[str] = []
        self.export_info: dict[str, Any] = {}
        self.geo_rate_limited: int = 0
        self.greynoise_rate_limited: int = 0
        self.geo_cached: int = 0
        self.greynoise_cached: int = 0

    def _refresh_caps(self) -> None:
        self.caps = detect_capabilities(self.console)
        self.err_caps = detect_capabilities(self.err_console)

    def _emit_gh_command(self, line: str) -> None:
        """Write an unstyled, single-line GitHub Actions workflow command directly to stream."""
        if not self.github_commands:
            return
        stream = getattr(self.console, "file", None)
        if stream is not None:
            stream.write(f"{line}\n")
            try:
                stream.flush()
            except Exception:
                pass
        else:
            print(line, flush=True)

    def _open_group(self, title: str) -> None:
        """Open a collapsible GitHub Actions log group, closing any lingering group first."""
        self._close_group()
        clean_title = _gh_escape_data(redact_text(title.strip()))
        self._group_open = True
        self._open_group_title = clean_title
        self._emit_gh_command(f"::group::{clean_title}")

    def _close_group(self) -> None:
        """Close the currently open GitHub Actions log group if one is open."""
        if self._group_open:
            self._emit_gh_command("::endgroup::")
            self._group_open = False
            self._open_group_title = ""

    def emit_warning(self, message: str) -> None:
        """Record and emit a redacted GitHub Actions warning annotation."""
        clean = redact_text(message).strip()
        if clean not in self.warnings:
            self.warnings.append(clean)
        self._emit_gh_command(f"::warning::{_gh_escape_data(clean)}")

    def emit_error(self, message: str) -> None:
        """Record and emit a redacted GitHub Actions error annotation."""
        clean = redact_text(message).strip()
        if clean not in self.errors:
            self.errors.append(clean)
        self._emit_gh_command(f"::error::{_gh_escape_data(clean)}")

    def close(self) -> None:
        """Ensure any open workflow log group is cleanly closed at teardown."""
        self._close_group()

    def _format_country(self, country_code: str | None) -> str:
        """Return uppercase ISO country code without emojis for clean CI logs."""
        return (country_code or "XX").upper()

    def _compact_url(self, url: str, max_len: int | None = None) -> str:
        """Redact and fit a URL into the active console width without truncating redaction markers."""
        redacted = redact_url(url)
        if redacted == "[REDACTED_EXTRA_SUB]":
            return redacted
        limit = max_len if max_len is not None else max(36, self.caps.width - 28)
        if len(redacted) <= limit:
            return redacted
        half = max(12, (limit - 3) // 2)
        return f"{redacted[:half]}...{redacted[-half:]}"

    def _truncate(self, text: str, max_len: int) -> str:
        if len(text) <= max_len:
            return text
        if max_len <= 3:
            return text[:max_len]
        return f"{text[:max_len - 3]}..."

    def _emit_line(self, renderable: Any) -> None:
        """Emit a single non-wrapped scrollback line safely."""
        self.console.print(renderable, soft_wrap=True)

    def _format_params(self, params: dict[str, Any]) -> str:
        """Format sanitized stage parameters for stage logs."""
        if not params:
            return ""
        parts: list[str] = []
        for k, v in params.items():
            if k in ("label",):
                continue
            key_lower = k.lower()
            if any(sec in key_lower for sec in ("token", "password", "secret", "key")):
                val_str = mask_secret(str(v)) if v else "(unset)"
            elif isinstance(v, list):
                val_str = ",".join(redact_text(str(item)) for item in v)
            else:
                val_str = redact_text(str(v))
            parts.append(f"{k}={val_str}")
        return " ".join(parts)

    def render_diagnostic_block(
        self,
        report: DiagnosticReport,
        target: str = "",
        affected: int | None = None,
        elapsed_sec: float | None = None,
        to_stderr: bool = True,
        examples: list[str] | None = None,
    ) -> None:
        """Render a Tier-1 multi-line failure block with aligned hanging indentation."""
        self._refresh_caps()
        use_err = to_stderr and (self.err_console is not None)
        con = self.err_console if use_err else self.console
        caps = self.err_caps if use_err else self.caps
        g = caps.glyphs

        con.print(f"[bold red]{g.cross} {redact_text(report.summary)}[/bold red]")

        grid = Table.grid(padding=(0, 1), expand=False)
        grid.add_column(no_wrap=True, width=11)
        grid.add_column(overflow="fold")

        if target:
            grid.add_row(Text("  target  :", style="dim"), Text(redact_text(target)))

        meta_parts: list[str] = []
        if elapsed_sec is not None:
            meta_parts.append(f"elapsed: {elapsed_sec:.2f}s")
        if affected is not None and affected > 0:
            meta_parts.append(f"affected: {affected}")
        if meta_parts:
            grid.add_row(Text("  metrics :", style="dim"), Text(" | ".join(meta_parts)))

        grid.add_row(Text("  raw_err :", style="dim"), Text(redact_text(report.raw_error)))
        grid.add_row(Text("  cause   :", style="yellow"), Text(redact_text(report.cause)))
        grid.add_row(Text("  hint    :", style="cyan"), Text(redact_text(report.hint)))
        if examples:
            grid.add_row(Text("  examples:", style="cyan"), Text("\n".join(examples)))

        con.print(grid)

    def render_cli_error(
        self,
        exc_or_msg: BaseException | str,
        context: str = "",
        examples: list[str] | None = None,
    ) -> None:
        """Render a fatal configuration/runtime error block and emit an ::error:: annotation."""
        self._close_group()
        if isinstance(exc_or_msg, BaseException):
            report = diagnose_exception(exc_or_msg, context=context)
        else:
            report = diagnose_error_text(str(exc_or_msg), summary=context or "CI execution error")

        self.emit_error(f"{report.summary}: {report.raw_error} (cause: {report.cause})")
        self.render_diagnostic_block(report, to_stderr=True, examples=examples)

    def render_header(self, workflow_name: str, description: str = "") -> None:
        """Render workflow header panel."""
        self._refresh_caps()
        g = self.caps.glyphs
        title = f"[bold cyan]xFlowOnline CI Run:[/bold cyan] [bold yellow]{workflow_name}[/bold yellow]"
        desc = redact_text(description or "Executing CI pipeline.")
        self.console.print(
            Panel(Text(desc), title=title, border_style="blue", box=g.box_style, padding=(0, 1))
        )

    def render_startup_context(
        self,
        workflow_name: str,
        description: str,
        config_path: Path | str | None,
        config: Any,
        stages: list[Any],
        xray_binary: Path | None = None,
    ) -> None:
        """Render complete CI execution environment context at workflow startup."""
        self._refresh_caps()
        g = self.caps.glyphs
        cfg_label = str(config_path) if config_path else f"{getattr(config, 'base_dir', Path('.')) / 'config.yaml'} (default)"
        stage_chain = " -> ".join(s.stage for s in stages) if stages else "(none)"

        grid = Table.grid(padding=(0, 1), expand=False)
        grid.add_column(no_wrap=True, width=10)
        grid.add_column(overflow="fold")

        grid.add_row(
            Text("Pipeline :", style="bold cyan"),
            Text(f"{redact_text(description or workflow_name)} ({len(stages)} stages)"),
        )
        grid.add_row(
            Text("Config   :", style="bold cyan"),
            Text(f"{cfg_label} (prefix: {config.general.node_prefix}, log: {config.general.log_level})"),
        )
        grid.add_row(
            Text("Storage  :", style="bold cyan"),
            Text(f"{config.paths.database_path} | In: {config.paths.input_file} | Out: {config.paths.output_file}"),
        )
        grid.add_row(
            Text("Sources  :", style="bold cyan"),
            Text(f"Subs: {config.paths.subscriptions_file} | Blacklist: {config.paths.blacklist_file}"),
        )
        if xray_binary is not None:
            xray_val = (
                f"{xray_binary} (socks_base: {config.xray.base_socks_port}, "
                f"startup_timeout: {config.xray.startup_timeout_sec}s)"
            )
        else:
            xray_val = (
                f"dir {config.paths.bin_dir} (socks_base: {config.xray.base_socks_port}, "
                f"startup_timeout: {config.xray.startup_timeout_sec}s)"
            )
        grid.add_row(Text("Xray     :", style="bold cyan"), Text(xray_val))
        grid.add_row(Text("Stages   :", style="bold cyan"), Text(stage_chain))

        panel = Panel(
            grid,
            title=f"[bold cyan]xFlowOnline CI Run:[/bold cyan] [bold yellow]{workflow_name}[/bold yellow]",
            border_style="blue",
            box=g.box_style,
            padding=(0, 1),
        )
        self.console.print(panel)

    def attach(self, event_bus: EventBus) -> None:
        """Register event handlers on the provided EventBus instance."""
        event_bus.subscribe(BinaryStatus, self.on_binary_status)
        event_bus.subscribe(StageStarted, self.on_stage_started)
        event_bus.subscribe(StageFinished, self.on_stage_finished)
        event_bus.subscribe(StageDiagnostic, self.on_stage_diagnostic)
        event_bus.subscribe(PipelineFailed, self.on_pipeline_failed)
        event_bus.subscribe(IngestProgress, self.on_ingest_progress)
        event_bus.subscribe(FilterBreakdown, self.on_filter_breakdown)
        event_bus.subscribe(BatchProgress, self.on_batch_progress)
        event_bus.subscribe(RoundProgress, self.on_round_progress)
        event_bus.subscribe(GeoProgress, self.on_geo_progress)
        event_bus.subscribe(StabilityProgress, self.on_stability_progress)
        event_bus.subscribe(GreyNoiseProgress, self.on_greynoise_progress)
        event_bus.subscribe(SubrankProgress, self.on_subrank_progress)
        event_bus.subscribe(DiagnosticProgress, self.on_diagnostic_progress)
        event_bus.subscribe(ExportProgress, self.on_export_progress)
        event_bus.subscribe(NodeTested, self.on_node_tested)

    def on_binary_status(self, event: BinaryStatus) -> None:
        """Handle Xray core binary discovery or download events."""
        g = self.caps.glyphs
        if event.status == "found":
            self._emit_line(f"[green]{g.check} Xray core ready:[/green] {event.binary_path}")
        elif event.status == "downloading":
            self._emit_line(
                f"[bold cyan]{g.stage_mark} Acquiring Xray core:[/bold cyan] {event.asset_name} "
                f"[dim]({redact_url(event.source_url)})[/dim]"
            )
        elif event.status == "installed":
            self._emit_line(f"[green]{g.check} Installed Xray core:[/green] {event.binary_path}")
        elif event.status == "error":
            report = diagnose_error_text(event.error or "Binary error", summary="Xray core acquisition failed")
            self.emit_error(f"Xray core acquisition failed: {event.error or 'Binary error'}")
            self.render_diagnostic_block(report, target=event.source_url, to_stderr=False)

    def on_stage_started(self, event: StageStarted) -> None:
        """Open a CI log group for the stage and emit sanitized configuration parameters."""
        self._refresh_caps()
        self._current_stage = event.stage_name
        self._current_stage_type = event.stage_type or event.stage_name
        self._stage_total = event.total_items
        self._stage_completed = 0
        self._current_round = 0
        self._round_active = False
        self._pass_count = 0
        self._fail_count = 0
        g = self.caps.glyphs

        idx_prefix = f"[{event.stage_index}/{event.total_stages}] " if event.total_stages > 0 else ""
        if event.stage_name == "ingest" or event.stage_type == "ingest":
            cand_label = "resolving configured sources"
        else:
            cand_label = f"{event.total_items} candidates"

        self._open_group(f"{idx_prefix}{event.stage_name} ({cand_label})")
        self._emit_line(
            f"[bold cyan]{g.stage_mark} {idx_prefix}Stage:[/bold cyan] [bold yellow]{event.stage_name}[/bold yellow] "
            f"[dim]({cand_label})[/dim]"
        )
        param_str = self._format_params(event.params)
        if param_str:
            self._emit_line(f"  [dim]params: {param_str}[/dim]")

    def on_ingest_progress(self, event: IngestProgress) -> None:
        """Render per-source ingestion telemetry inside the active group."""
        g = self.caps.glyphs
        src_disp = self._compact_url(event.source) if event.source_type == "subscription" else event.source
        if event.error:
            tag, detail = summarize_node_failure(event.error)
            status_str = f" [dim](http {event.http_status})[/dim]" if event.http_status else ""
            self._emit_line(
                f"  [bold red]{g.cross} FAIL[/bold red]  [dim]{event.source_type:<12}[/dim] {src_disp}  [red]{tag}[/red]{status_str}"
            )
            self._emit_line(f"    [dim]cause: {redact_text(detail)}[/dim]")
            return

        elapsed_str = f"{event.elapsed_ms:.0f} ms" if event.elapsed_ms is not None else "-"
        self._emit_line(
            f"  [bold green]{g.check} LOAD[/bold green]  [dim]{event.source_type:<12}[/dim] {src_disp}  "
            f"[cyan]{event.parsed_count} nodes[/cyan] [dim]({elapsed_str})[/dim]"
        )
        details = [f"extracted: {event.extracted_count}"]
        if event.failed_parse_count:
            details.append(f"unparsed: {event.failed_parse_count}")
        if event.capped_from:
            details.append(f"sampled from: {event.capped_from}")
        if event.http_status:
            details.append(f"http: {event.http_status}")
        self._emit_line(f"    [dim]{' | '.join(details)}[/dim]")

    def on_filter_breakdown(self, event: FilterBreakdown) -> None:
        """Render and record itemized FilterStage drop counts."""
        self.filter_breakdowns.append(
            {
                "stage": event.stage_name,
                "total_in": event.total_in,
                "retained": event.retained,
                "dropped": event.dropped,
                "reasons": dict(event.reasons),
                "dedup_by": event.dedup_by,
            }
        )
        if not event.reasons and event.dropped == 0 and not event.dedup_by:
            return

        g = self.caps.glyphs
        table = Table(
            title=f"[bold yellow]Filter Breakdown ({event.stage_name})[/bold yellow]",
            box=g.box_style,
            border_style="blue",
            header_style="bold cyan",
            padding=(0, 1),
            expand=False,
        )
        table.add_column("Category")
        table.add_column("Count", justify="right", style="bold yellow", no_wrap=True)
        table.add_column("Outcome", style="dim", no_wrap=True)

        table.add_row("Total Ingested", str(event.total_in), "[cyan]Input[/cyan]")
        table.add_row("Retained", str(event.retained), "[green]Passed[/green]")
        table.add_row("Total Excluded", str(event.dropped), "[red]Dropped[/red]")
        for reason, count in event.reasons.items():
            table.add_row(f"  {g.bullet} {reason.replace('_', ' ').title()}", str(count), "[red]Excluded[/red]")

        self._emit_line(table)
        if event.dedup_by:
            self._emit_line(f"  [dim]dedup_by: {event.dedup_by}[/dim]")
        for sample in event.sample_errors:
            self._emit_line(f"  [dim]sample drop: {redact_text(sample)}[/dim]")

    def on_batch_progress(self, event: BatchProgress) -> None:
        """Render per-node latency probing lines cleanly in non-TTY logs."""
        self._stage_completed = event.current_node
        if event.success:
            self._pass_count += 1
        else:
            self._fail_count += 1

        g = self.caps.glyphs
        idx_str = f"[{event.current_node:03d}/{event.total_nodes:03d}]" if event.total_nodes else f"[{event.current_node:03d}]"
        proto_ep = " ".join(p for p in (event.protocol, redact_text(event.endpoint)) if p).strip()
        if event.success:
            lat_disp = f"{event.latency_ms:.0f} ms" if event.latency_ms is not None else "-"
            self._emit_line(
                f"  [bold green]{g.check}[/bold green] [dim]{idx_str}[/dim] [bold green]PASS[/bold green]  "
                f"[cyan]{event.node_id[:8]}[/cyan]  {proto_ep}  [green]{lat_disp}[/green]"
            )
            meta_bits: list[str] = []
            if event.source_url:
                meta_bits.append(f"source: {self._compact_url(event.source_url, max_len=40)}")
            if event.batch_index and event.total_batches:
                meta_bits.append(f"batch {event.batch_index}/{event.total_batches}")
            if event.pass_num > 1:
                meta_bits.append(f"pass {event.pass_num}")
            if meta_bits:
                self._emit_line(f"    [dim]{' | '.join(meta_bits)}[/dim]")
        else:
            tag, detail = summarize_node_failure(event.error)
            self._emit_line(
                f"  [bold red]{g.cross}[/bold red] [dim]{idx_str}[/dim] [bold red]FAIL[/bold red]  "
                f"[cyan]{event.node_id[:8]}[/cyan]  {proto_ep}  [red]{tag}[/red]"
            )
            detail_bits = [f"cause: {redact_text(detail)}"]
            if event.batch_index and event.total_batches:
                detail_bits.append(f"batch {event.batch_index}/{event.total_batches}")
            if event.pass_num > 1:
                detail_bits.append(f"pass {event.pass_num}")
            if event.elapsed_ms is not None:
                detail_bits.append(f"{event.elapsed_ms:.0f} ms")
            self._emit_line(f"    [dim]{' | '.join(detail_bits)}[/dim]")

    def on_round_progress(self, event: RoundProgress) -> None:
        """Render multi-round speed tournament progress inside the stage group."""
        g = self.caps.glyphs
        if self._current_round != event.round_num:
            if self._current_round > 0 and self._round_active:
                self._emit_line(f"  [bold yellow]{g.round_end} Round {self._current_round} Complete[/bold yellow]")
            self._current_round = event.round_num
            self._round_active = True
            self._pass_count = 0
            self._fail_count = 0
            self._emit_line(
                f"  [bold yellow]{g.round_start} Round {event.round_num}[/bold yellow] [dim]({event.total} candidates competing)[/dim]"
            )

        if event.passed:
            self._pass_count += 1
        else:
            self._fail_count += 1

        pct = (event.completed / event.total) * 100.0 if event.total > 0 else 0.0
        status = "[bold green]PASS[/bold green]" if event.passed else "[bold red]FAIL[/bold red]"
        speed_str = f"{event.speed_mbps:.2f} Mbps" if event.speed_mbps is not None else "0.00 Mbps"
        proto_ep = " ".join(p for p in (event.protocol, redact_text(event.endpoint)) if p).strip()
        ep_part = f" {proto_ep}" if proto_ep else ""
        self._emit_line(
            f"  {g.round_pipe} {status} [cyan]{event.node_id[:8]}[/cyan]{ep_part} {g.arrow} "
            f"[cyan]{speed_str:>10}[/cyan] [dim]({event.completed}/{event.total} - {pct:.0f}%)[/dim]"
        )

        detail_bits: list[str] = []
        if event.bytes_downloaded is not None:
            detail_bits.append(f"bytes: {event.bytes_downloaded}")
        if event.threshold_mbps is not None:
            detail_bits.append(f"min: {event.threshold_mbps:.2f} Mbps")
        if event.elapsed_ms is not None:
            detail_bits.append(f"elapsed: {event.elapsed_ms:.0f} ms")
        if event.partial_timeout:
            detail_bits.append("partial timeout")
        if event.points_awarded:
            detail_bits.append(f"+{event.points_awarded} pts")
        if event.strikes:
            detail_bits.append(f"strikes: {event.strikes}/3")
        if event.is_dead:
            detail_bits.append("marked dead")
        if event.error:
            detail_bits.append(f"err: {redact_text(event.error)}")
        if detail_bits:
            self._emit_line(f"  {g.round_pipe}   [dim]{' | '.join(detail_bits)}[/dim]")

    def on_geo_progress(self, event: GeoProgress) -> None:
        """Render Geo/Google lookup telemetry including HTTP 429 rate-limit retention."""
        g = self.caps.glyphs
        cc_str = self._format_country(event.country_code)
        if event.rate_limited:
            self.geo_rate_limited += 1
        if event.cached:
            self.geo_cached += 1
        if event.is_blocked:
            self._fail_count += 1
        else:
            self._pass_count += 1

        pct = (event.completed / event.total) * 100.0 if event.total > 0 else 0.0
        isp_clean = self._truncate((event.isp or "Unknown").rstrip(","), 24)
        exit_part = f" [dim](exit: {event.exit_ip})[/dim]" if event.exit_ip else ""
        if event.rate_limited and not event.is_blocked:
            badge = f"[bold yellow]{g.warn} RATE-LIMITED[/bold yellow]"
        elif event.is_blocked:
            badge = f"[bold red]{g.cross} BLOCKED[/bold red]"
        else:
            badge = f"[bold green]{g.check} OK[/bold green]"

        self._emit_line(
            f"  {badge} [cyan]{event.node_id[:8]}[/cyan] {g.arrow} "
            f"{cc_str} {g.sep} {isp_clean}{exit_part} [dim]({event.completed}/{event.total} - {pct:.0f}%)[/dim]"
        )

        details: list[str] = []
        if event.google_country:
            details.append(f"google: {event.google_country}")
        if event.rate_limited:
            details.append("rate_limited: retained")
        if event.cached:
            details.append("(cached)")
        if event.pass_num > 1:
            details.append(f"round {event.pass_num}")
        if event.elapsed_ms is not None:
            details.append(f"{event.elapsed_ms:.1f} ms")
        if event.is_blocked and event.reason:
            details.append(f"reason: {redact_text(event.reason)}")
        if event.auto_blacklisted:
            details.append("action: auto-blacklisted")
        if event.error:
            details.append(f"probe_err: {redact_text(event.error)}")
        if details:
            self._emit_line(f"    [dim]{' | '.join(details)}[/dim]")

    def on_stability_progress(self, event: StabilityProgress) -> None:
        """Render exit-IP stability check telemetry."""
        g = self.caps.glyphs
        failed = event.is_rotating or event.unresolved or not event.ip1
        if failed:
            self._fail_count += 1
        else:
            self._pass_count += 1

        pct = (event.completed / event.total) * 100.0 if event.total > 0 else 0.0
        if event.is_rotating:
            badge = f"[bold red]{g.cross} ROTATING[/bold red]"
            summary = f"[red]{event.ip1} != {event.ip2}[/red]"
        elif event.unresolved or not event.ip1:
            badge = f"[bold yellow]{g.warn} UNRESOLVED[/bold yellow]"
            summary = f"[dim]{event.ip1 or 'no_ip'}[/dim]"
        else:
            badge = f"[bold green]{g.check} STATIC[/bold green]"
            summary = f"[green]{event.ip1}[/green] [dim]({event.probes} probes / {event.interval_sec:.1f}s)[/dim]"

        self._emit_line(
            f"  {badge} [cyan]{event.node_id[:8]}[/cyan] {g.arrow} {summary} "
            f"[dim]({event.completed}/{event.total} - {pct:.0f}%)[/dim]"
        )

        details: list[str] = []
        if event.ip1 or event.ip2:
            details.append(f"ip1: {event.ip1 or '-'} | ip2: {event.ip2 or '-'}")
        if event.pass_num > 1:
            details.append(f"round {event.pass_num}")
        if event.elapsed_ms is not None:
            details.append(f"{event.elapsed_ms:.0f} ms")
        if event.auto_blacklisted:
            details.append("action: auto-blacklisted")
        if event.reason:
            details.append(f"reason: {redact_text(event.reason)}")
        if details:
            self._emit_line(f"    [dim]{' | '.join(details)}[/dim]")

    def on_greynoise_progress(self, event: GreyNoiseProgress) -> None:
        """Render GreyNoise reputation telemetry including HTTP 429 rate-limit exemption."""
        g = self.caps.glyphs
        if event.rate_limited:
            self.greynoise_rate_limited += 1
        if event.cached:
            self.greynoise_cached += 1
        if event.is_dirty:
            self._fail_count += 1
        else:
            self._pass_count += 1

        pct = (event.completed / event.total) * 100.0 if event.total > 0 else 0.0
        if event.rate_limited:
            badge = f"[bold yellow]{g.warn} RATE-LIMITED[/bold yellow]"
            summary = f"[yellow]{redact_text(event.reason or 'http_429_retained')}[/yellow]"
        elif event.unverified:
            badge = f"[bold yellow]{g.warn} UNVERIFIED[/bold yellow]"
            summary = f"[yellow]{redact_text(event.reason or 'check failed')}[/yellow]"
        elif event.is_dirty:
            badge = f"[bold red]{g.cross} DIRTY[/bold red]"
            summary = f"[red]{redact_text(event.reason)}[/red]"
        else:
            badge = f"[bold green]{g.check} CLEAN[/bold green]"
            summary = "[green]No malicious scanning observed[/green]"

        ip_label = f" ({event.ip})" if event.ip else ""
        self._emit_line(
            f"  {badge} [cyan]{event.node_id[:8]}[/cyan]{ip_label} {g.arrow} {summary} "
            f"[dim]({event.completed}/{event.total} - {pct:.0f}%)[/dim]"
        )

        details: list[str] = []
        if event.classification:
            details.append(f"class: {event.classification}")
        if event.trust_level:
            details.append(f"trust: {event.trust_level}")
        if event.noise:
            details.append("noise: true")
        if event.riot:
            details.append("riot: true")
        if event.rate_limited:
            details.append("rate_limited: retained")
        if event.cached:
            details.append("(cached)")
        if event.pass_num > 1:
            details.append(f"round {event.pass_num}")
        if event.elapsed_ms is not None:
            details.append(f"{event.elapsed_ms:.0f} ms")
        if event.auto_blacklisted:
            details.append("action: auto-blacklisted")
        if event.error:
            details.append(f"err: {redact_text(event.error)}")
        if details:
            self._emit_line(f"    [dim]{' | '.join(details)}[/dim]")

    def on_subrank_progress(self, event: SubrankProgress) -> None:
        """Render subscription source Wilson score benchmark telemetry."""
        g = self.caps.glyphs
        if event.alive_count > 0:
            self._pass_count += 1
        else:
            self._fail_count += 1

        pct = (event.completed / event.total) * 100.0 if event.total > 0 else 0.0
        url_disp = self._compact_url(event.source_url, max_len=52)
        if event.is_local:
            status = f"[bold cyan]{g.bullet} LOCAL[/bold cyan]"
            detail = f"{event.sample_size} nodes [dim](local file)[/dim]"
            score_str = "[cyan]1.0000[/cyan]"
        else:
            status = (
                f"[bold green]{g.check} PASS[/bold green]"
                if event.alive_count > 0
                else f"[bold red]{g.cross} DEAD[/bold red]"
            )
            alive_ratio = (event.alive_count / event.sample_size * 100.0) if event.sample_size > 0 else 0.0
            detail = f"{event.alive_count:>2}/{event.sample_size:<2} alive [dim]({alive_ratio:>5.1f}%)[/dim]"
            score_str = f"Wilson: [bold yellow]{event.wilson_score:.4f}[/bold yellow]"

        self._emit_line(
            f"  {status} {url_disp} {g.arrow} {detail} [dim]{g.sep}[/dim] {score_str} "
            f"[dim]({event.completed}/{event.total} - {pct:.0f}%)[/dim]"
        )
        sub_meta: list[str] = []
        if event.total_candidates:
            sub_meta.append(f"total: {event.total_candidates}")
        if event.valid_sampled:
            sub_meta.append(f"valid_sampled: {event.valid_sampled}")
        if event.elapsed_ms is not None:
            sub_meta.append(f"{event.elapsed_ms:.0f} ms")
        if event.error:
            sub_meta.append(f"err: {redact_text(event.error)}")
        if sub_meta:
            self._emit_line(f"    [dim]{' | '.join(sub_meta)}[/dim]")

    def on_diagnostic_progress(self, event: DiagnosticProgress) -> None:
        """Render multi-pass PhysicsDiagnosticStage telemetry."""
        g = self.caps.glyphs
        if event.success:
            self._pass_count += 1
        else:
            self._fail_count += 1

        proto_ep = " ".join(p for p in (event.protocol, redact_text(event.endpoint)) if p).strip()
        if event.success:
            lat_str = f"{event.latency_ms:.0f} ms" if event.latency_ms is not None else "-"
            spd_str = f"{event.speed_mbps:.2f} Mbps" if event.speed_mbps is not None else "-"
            self._emit_line(
                f"  [bold green]{g.check}[/bold green] [dim][P{event.pass_num}/{event.total_passes} {event.completed}/{event.total}][/dim] "
                f"[bold green]PASS[/bold green]  [cyan]{event.node_id[:8]}[/cyan]  {proto_ep}  "
                f"[green]{lat_str}[/green]  [cyan]{spd_str}[/cyan]"
            )
        else:
            tag, detail = summarize_node_failure(event.error)
            self._emit_line(
                f"  [bold red]{g.cross}[/bold red] [dim][P{event.pass_num}/{event.total_passes} {event.completed}/{event.total}][/dim] "
                f"[bold red]FAIL[/bold red]  [cyan]{event.node_id[:8]}[/cyan]  {proto_ep}  [red]{tag}[/red]"
            )
            self._emit_line(f"    [dim]cause: {redact_text(detail)}[/dim]")

    def on_export_progress(self, event: ExportProgress) -> None:
        """Render and record ExportStage persistence telemetry."""
        g = self.caps.glyphs
        self.export_info = {
            "target_file": event.target_file,
            "exported_count": event.exported_count,
            "sqlite_synced": event.sqlite_synced,
            "sqlite_errors": event.sqlite_errors,
            "csv_file": event.csv_file,
            "csv_rows": event.csv_rows,
        }
        if event.target_file:
            self._emit_line(
                f"  [green]{g.check} File export:[/green] {event.exported_count} URI(s) written to {event.target_file}"
            )
        self._emit_line(
            f"  [green]{g.check} SQLite sync:[/green] {event.sqlite_synced} node(s) synced"
            + (f" [red]({event.sqlite_errors} errors)[/red]" if event.sqlite_errors else "")
        )
        if event.csv_file:
            self._emit_line(
                f"  [green]{g.check} Subrank CSV:[/green] {event.csv_rows} row(s) written to {event.csv_file}"
            )

    def on_stage_diagnostic(self, event: StageDiagnostic) -> None:
        """Render warnings/diagnostics and emit GitHub workflow annotations for warnings/errors."""
        g = self.caps.glyphs
        stage_label = event.stage_name or self._current_stage or "pipeline"
        if event.severity == "error":
            report = diagnose_error_text(
                event.error or event.detail,
                summary=f"{stage_label}: {event.title}",
            )
            self.emit_error(f"[{stage_label}] {event.title}: {redact_text(event.error or event.detail)}")
            self.render_diagnostic_block(
                report,
                target=event.target,
                affected=event.affected_count,
                elapsed_sec=event.elapsed_sec,
                to_stderr=True,
            )
            return

        if event.severity == "warning":
            self.emit_warning(f"[{stage_label}] {event.title}: {redact_text(event.detail)}")
            self._emit_line(
                f"  [yellow]{g.warn} {event.title}:[/yellow] [dim]{redact_text(event.detail)}[/dim]"
            )
            return

        self._emit_line(
            f"  [cyan]{g.bullet} {event.title}:[/cyan] [dim]{redact_text(event.detail)}[/dim]"
        )

    def on_pipeline_failed(self, event: PipelineFailed) -> None:
        """Close the active log group and emit Tier-1 diagnostic report plus ::error:: annotation."""
        self._close_group()
        report = diagnose_error_text(
            f"{event.error_type}: {event.error_message}",
            summary=f"Stage [{event.stage_index}/{event.total_stages}] '{event.stage_name}' aborted",
        )
        self.emit_error(
            f"Stage '{event.stage_name}' aborted ({event.error_type}): {event.error_message}"
        )
        self.render_diagnostic_block(
            report,
            target=f"stage:{event.stage_name}",
            elapsed_sec=event.elapsed_sec,
            to_stderr=True,
        )

    def on_node_tested(self, event: NodeTested) -> None:
        """Handle individual NodeTested debug telemetry."""
        logger.debug(
            "Node tested: %s (success=%s, latency=%s, speed=%s, error=%s)",
            event.node_id,
            event.success,
            event.latency_ms,
            event.speed_mbps,
            redact_text(event.error or ""),
        )

    def on_stage_finished(self, event: StageFinished) -> None:
        """Record stage completion metrics and close its GitHub Actions log group."""
        g = self.caps.glyphs
        if self._round_active:
            self._emit_line(f"  [bold yellow]{g.round_end} Round {self._current_round} Complete[/bold yellow]")
            self._round_active = False

        self.stage_history.append(
            {
                "stage": event.stage_name,
                "stage_type": self._current_stage_type,
                "passed": event.passed_items,
                "failed": event.failed_items,
                "cached": event.cached_items,
                "elapsed_sec": event.elapsed_sec,
                "throughput": event.throughput_per_sec,
            }
        )

        drop_str = f", [red]{event.failed_items} dropped[/red]" if event.failed_items > 0 else ""
        cache_str = f", [dim]{event.cached_items} cached[/dim]" if event.cached_items > 0 else ""
        timing_bits: list[str] = []
        if event.elapsed_sec is not None:
            timing_bits.append(f"{event.elapsed_sec:.2f}s")
        if event.throughput_per_sec is not None:
            timing_bits.append(f"{event.throughput_per_sec:.1f}/s")
        timing_str = f" [dim]({', '.join(timing_bits)})[/dim]" if timing_bits else ""

        self._emit_line(
            f"  [bold green]{g.check}[/bold green] [dim]Completed[/dim] [bold yellow]{event.stage_name}[/bold yellow]: "
            f"[green]{event.passed_items} passed[/green]{drop_str}{cache_str}{timing_str}"
        )
        self._close_group()

    def on_interrupted(
        self,
        ctx: PipelineContext | None = None,
        elapsed_sec: float | None = None,
    ) -> None:
        """Close any active group on cancellation and print partial results."""
        g = self.caps.glyphs
        if self._round_active:
            self._emit_line(f"  [bold yellow]{g.round_end} Round {self._current_round} Interrupted[/bold yellow]")
            self._round_active = False
        self._close_group()

        self.emit_warning("Pipeline interrupted before normal completion.")
        self.console.print(
            f"\n[bold yellow]{g.warn} Pipeline interrupted. Rendering partial results...[/bold yellow]"
        )
        if ctx is not None and (ctx.candidates or ctx.source_scores):
            self.render_final_summary(ctx, elapsed_sec=elapsed_sec, interrupted=True)
        elif elapsed_sec is not None:
            self.console.print(f"[dim]Elapsed before interruption: {elapsed_sec:.2f}s[/dim]\n")

    def render_final_summary(
        self,
        ctx: PipelineContext,
        elapsed_sec: float | None = None,
        interrupted: bool = False,
    ) -> None:
        """Render final stage funnel and top surviving nodes (or subrank leaderboard) cleanly."""
        self._close_group()
        self._refresh_caps()
        g = self.caps.glyphs
        compact = self.caps.width < 92

        is_subrank = (
            getattr(ctx, "workflow_name", "") == "subrank"
            or "subrank" in getattr(ctx, "workflow_name", "")
            or (bool(ctx.source_scores) and not ctx.candidates)
        )
        if is_subrank and ctx.source_scores:
            status_word = "interrupted" if interrupted else "completed"
            elapsed_lbl = f" | elapsed: {elapsed_sec:.2f}s" if elapsed_sec is not None else ""
            table = Table(
                title=f"[bold yellow]Subscription Benchmark Leaderboard (Wilson 95% CI, {status_word}{elapsed_lbl})[/bold yellow]",
                box=g.box_style,
                border_style="blue",
                header_style="bold cyan",
                padding=(0, 1),
                expand=False,
            )
            table.add_column("Rank", justify="right", style="bold", no_wrap=True)
            table.add_column("Source URL", overflow="fold" if compact else "ellipsis")
            table.add_column("Wilson Score", justify="right", style="bold green", no_wrap=True)

            for idx, (url, score) in enumerate(
                sorted(ctx.source_scores.items(), key=lambda x: x[1], reverse=True),
                start=1,
            ):
                table.add_row(str(idx), redact_url(url), f"{score:.4f}")

            self.console.print(table)
            if elapsed_sec is not None:
                self.console.print(f"[dim]Finished in {elapsed_sec:.2f}s[/dim]\n")
            return

        status_lbl = "partial / interrupted" if interrupted else "completed"
        elapsed_lbl = f" | elapsed: {elapsed_sec:.2f}s" if elapsed_sec is not None else ""
        stage_counts = " | ".join(f"{s['stage']}: {s['passed']}" for s in self.stage_history[-5:])
        banner_lines = [
            f"[bold cyan]Workflow :[/bold cyan] {getattr(ctx, 'workflow_name', 'default')} [dim](status: {status_lbl}{elapsed_lbl})[/dim]",
            f"[bold cyan]Survivors:[/bold cyan] {len(ctx.candidates)} node(s)"
            + (f" [dim]| {stage_counts}[/dim]" if stage_counts else ""),
        ]
        if self.geo_rate_limited or self.greynoise_rate_limited:
            banner_lines.append(
                f"[bold yellow]429 Hold :[/bold yellow] Geo retained={self.geo_rate_limited}, GreyNoise retained={self.greynoise_rate_limited}"
            )

        self.console.print(
            Panel(
                "\n".join(banner_lines),
                title="[bold yellow]CI Run Summary[/bold yellow]",
                border_style="yellow" if interrupted else "blue",
                box=g.box_style,
                padding=(0, 1),
            )
        )

        display_limit = min(25, len(ctx.candidates))
        table = Table(
            title=f"[bold yellow]Pipeline Results - Top Surviving Nodes ({len(ctx.candidates)} Total)[/bold yellow]",
            box=g.box_style,
            border_style="blue",
            header_style="bold cyan",
            padding=(0, 1),
            expand=False,
        )
        table.add_column("#", justify="right", style="dim", no_wrap=True)
        table.add_column("Seq" if compact else "Seq ID", justify="right", style="bold yellow", no_wrap=True)
        table.add_column("CC" if compact else "Country", justify="center", no_wrap=True)
        table.add_column("ISP", max_width=10 if compact else 24, overflow="ellipsis")
        table.add_column("Lat" if compact else "Latency", justify="right", style="green", no_wrap=True)
        table.add_column("Speed", justify="right", style="cyan", no_wrap=True)
        table.add_column("Pts" if compact else "Score", justify="right", style="magenta", no_wrap=True)
        table.add_column("Proto", style="blue", no_wrap=True)
        table.add_column("ID" if compact else "Node ID", style="dim", no_wrap=True)

        for idx, cand in enumerate(ctx.candidates[:display_limit], start=1):
            cc_str = self._format_country(cand.country_code)
            lat_str = f"{cand.latency_ms:.0f} ms" if cand.latency_ms is not None else "-"
            spd_str = f"{cand.speed_mbps:.1f} M" if cand.speed_mbps is not None else "-"
            if cand.effective_speed_mbps:
                spd_str = f"{cand.effective_speed_mbps:.1f}M*" if compact else f"{cand.effective_speed_mbps:.1f} M (eff)"
            score_str = f"{cand.cumulative_score} pts" if cand.cumulative_score else "0 pts"
            proto_str = (cand.node.protocol or "").upper()
            seq_str = f"{cand.seq_id:04d}" if cand.seq_id is not None else "-"
            isp_clean = self._truncate((cand.isp or "Unknown").rstrip(","), 10 if compact else 24)

            table.add_row(
                str(idx),
                seq_str,
                cc_str,
                isp_clean,
                lat_str,
                spd_str,
                score_str,
                proto_str,
                cand.node_id[:8],
            )

        self.console.print(table)
        if len(ctx.candidates) > display_limit:
            self.console.print(
                f"[dim]... and {len(ctx.candidates) - display_limit} more nodes exported to output files.[/dim]"
            )
        if elapsed_sec is not None and not interrupted:
            self.console.print(
                f"[bold green]{g.check} Pipeline finished successfully[/bold green] [dim]in {elapsed_sec:.2f}s[/dim]\n"
            )

    def render_stats(
        self,
        stats: dict[str, Any],
        leaderboard: list[dict[str, Any]],
        top_nodes: list[Any],
    ) -> None:
        """Render SQLite database statistics, subscription leaderboard, and top ranked nodes."""
        self._refresh_caps()
        g = self.caps.glyphs
        compact = self.caps.width < 92

        stat_table = Table(
            title="[bold yellow]XrayFlow Database Overview[/bold yellow]",
            box=g.box_style,
            border_style="blue",
            header_style="bold cyan",
            padding=(0, 1),
            expand=False,
        )
        stat_table.add_column("Metric")
        stat_table.add_column("Value", justify="right", style="bold green", no_wrap=True)

        avg_lat = float(stats.get("avg_latency", 0.0) or 0.0)
        avg_lat_str = f"{avg_lat:.2f} ms" if avg_lat > 0 else "-"

        stat_table.add_row("Total Persistent Nodes", str(stats.get("total_nodes", 0)))
        stat_table.add_row("Active Nodes (Alive)", str(stats.get("active_nodes", 0)))
        stat_table.add_row("Dead / 3-Strike Pruned Nodes", str(stats.get("dead_nodes", 0)))
        stat_table.add_row("Nodes Tested at Least Once", str(stats.get("tested_nodes", 0)))
        stat_table.add_row("Distinct Subscription Sources", str(stats.get("total_sources", 0)))
        stat_table.add_row("Total Scoring Runs Recorded", str(stats.get("total_runs", 0)))
        stat_table.add_row("Average Alive Latency", avg_lat_str)
        self.console.print(stat_table)

        if leaderboard:
            sub_table = Table(
                title="[bold yellow]Historical Subscription Leaderboard (Wilson Score)[/bold yellow]",
                box=g.box_style,
                border_style="blue",
                header_style="bold cyan",
                padding=(0, 1),
                expand=False,
            )
            sub_table.add_column("#", justify="right", style="dim", no_wrap=True)
            sub_table.add_column("Source URL", max_width=28 if compact else 48, overflow="fold")
            sub_table.add_column("Net" if compact else "Network", style="blue", no_wrap=True)
            sub_table.add_column("Tested", justify="right", no_wrap=True)
            sub_table.add_column("Alive", justify="right", style="green", no_wrap=True)
            sub_table.add_column("Wilson" if compact else "Avg Wilson Score", justify="right", style="bold green", no_wrap=True)

            for idx, row in enumerate(leaderboard[:15], start=1):
                sub_table.add_row(
                    str(idx),
                    redact_url(str(row.get("source_url", ""))),
                    str(row.get("network", "all")),
                    str(row.get("total_tested", 0)),
                    str(row.get("total_alive", 0)),
                    f"{float(row.get('avg_wilson_score', 0.0)):.4f}",
                )
            self.console.print(sub_table)

        if top_nodes:
            node_table = Table(
                title=f"[bold yellow]Top Active Nodes in Database (Top {len(top_nodes)})[/bold yellow]",
                box=g.box_style,
                border_style="blue",
                header_style="bold cyan",
                padding=(0, 1),
                expand=False,
            )
            node_table.add_column("Seq" if compact else "Seq ID", justify="right", style="bold yellow", no_wrap=True)
            node_table.add_column("CC" if compact else "Country", justify="center", no_wrap=True)
            node_table.add_column("ISP", max_width=14 if compact else 24, overflow="ellipsis")
            node_table.add_column("Lat" if compact else "Latency", justify="right", style="green", no_wrap=True)
            node_table.add_column("Speed", justify="right", style="cyan", no_wrap=True)
            node_table.add_column("Pts" if compact else "Points", justify="right", style="magenta", no_wrap=True)
            node_table.add_column("Proto", style="blue", no_wrap=True)
            node_table.add_column("ID" if compact else "Node ID", style="dim", no_wrap=True)

            for node in top_nodes:
                cc_str = self._format_country(node.geo_country)
                lat_str = f"{node.http_latency_ms:.0f} ms" if node.http_latency_ms is not None else "-"
                spd_str = f"{node.last_speed_mbps:.1f} M" if node.last_speed_mbps is not None else "-"
                score_str = f"{node.cumulative_score} pts"
                seq_str = f"{node.seq_id:04d}" if node.seq_id is not None else "-"

                node_table.add_row(
                    seq_str,
                    cc_str,
                    self._truncate((node.isp or "Unknown").rstrip(","), 14 if compact else 24),
                    lat_str,
                    spd_str,
                    score_str,
                    node.protocol.upper() if node.protocol else "-",
                    node.node_id[:8],
                )
            self.console.print(node_table)

    def render_workflows_table(self, workflows: list[dict[str, Any]], workflows_dir: Path) -> None:
        """Render available workflow presets."""
        self._refresh_caps()
        g = self.caps.glyphs
        table = Table(
            title=f"[bold yellow]Available Workflows ({workflows_dir})[/bold yellow]",
            box=g.box_style,
            border_style="blue",
            header_style="bold cyan",
            padding=(0, 1),
            expand=False,
        )
        table.add_column("Workflow", style="bold yellow", no_wrap=True)
        table.add_column("File", style="dim", no_wrap=True)
        table.add_column("Stages", justify="right", style="green", no_wrap=True)
        table.add_column("Pipeline / Description", overflow="fold")

        for item in workflows:
            if item.get("error"):
                desc_cell = f"[bold red]Invalid YAML:[/bold red] {redact_text(str(item['error']))}"
            else:
                chain = " -> ".join(item.get("stages", []))
                desc_text = redact_text(str(item.get("description", "")))
                desc_cell = f"{desc_text}\n[dim]{chain}[/dim]" if chain else desc_text
            table.add_row(
                str(item.get("name", "")),
                str(item.get("filename", "")),
                str(item.get("stage_count", 0)),
                desc_cell,
            )

        self.console.print(table)

    def render_clean_scores_result(
        self,
        db_path: Path,
        affected: int,
        detail: str,
        input_only: bool,
    ) -> None:
        """Render clean-scores confirmation."""
        self._refresh_caps()
        g = self.caps.glyphs
        scope_label = "input_file match" if input_only else "all alive nodes"
        self.console.print(
            f"[bold green]{g.check} Cleaned scores in database:[/bold green] "
            f"Reset cumulative_score=0 and tournament_rank=NULL for [bold yellow]{affected}[/bold yellow] alive node(s)."
        )
        self.console.print(f"  [dim]database: {db_path} | scope: {scope_label} ({detail})[/dim]")


# Backwards-compatible alias used by src.cli.main
RichEventSubscriber = CIEventSubscriber


def build_github_step_summary_markdown(
    ctx: PipelineContext | None,
    meta: dict[str, Any],
    presenter: CIEventSubscriber | None = None,
) -> str:
    """Build sanitized Markdown suitable for GitHub Actions ``$GITHUB_STEP_SUMMARY``."""
    workflow = _md_cell(str(meta.get("workflow", "unknown")))
    status = _md_cell(str(meta.get("status", "unknown")))
    elapsed = meta.get("elapsed_sec")
    elapsed_str = f"{float(elapsed):.2f}s" if isinstance(elapsed, (int, float)) else "-"
    surviving = int(meta.get("surviving_count", 0) or 0)
    min_nodes = int(meta.get("min_nodes", 1) or 0)
    publish_output = bool(meta.get("publish_output", False))
    output_file = redact_text(str(meta.get("output_file") or "-"))
    csv_file = redact_text(str(meta.get("csv_file") or "-"))

    lines: list[str] = [
        f"## xFlowOnline CI Run: `{workflow}`",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Status | `{status}` |",
        f"| Elapsed | `{elapsed_str}` |",
        f"| Surviving Nodes | `{surviving}` (min required: `{min_nodes}`) |",
        f"| Publish to `xflow.txt` | `{'yes' if publish_output else 'no'}` |",
        f"| Staged Output | `{_md_cell(output_file)}` |",
    ]
    if meta.get("csv_file"):
        lines.append(f"| Subrank CSV | `{_md_cell(csv_file)}` |")

    stage_history = presenter.stage_history if presenter is not None else []
    if stage_history:
        lines.extend(
            [
                "",
                "### Stage Funnel & Timing",
                "",
                "| # | Stage | Passed | Dropped | Cached | Elapsed | Throughput |",
                "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for idx, stage in enumerate(stage_history, start=1):
            st_name = _md_cell(str(stage.get("stage", "")))
            st_pass = int(stage.get("passed", 0) or 0)
            st_drop = int(stage.get("failed", 0) or 0)
            st_cache = int(stage.get("cached", 0) or 0)
            st_el = stage.get("elapsed_sec")
            st_tp = stage.get("throughput")
            el_cell = f"{float(st_el):.2f}s" if isinstance(st_el, (int, float)) else "-"
            tp_cell = f"{float(st_tp):.1f}/s" if isinstance(st_tp, (int, float)) else "-"
            lines.append(
                f"| {idx} | `{st_name}` | {st_pass} | {st_drop} | {st_cache} | {el_cell} | {tp_cell} |"
            )

    geo_429 = int(meta.get("geo_rate_limited", 0) or 0)
    gn_429 = int(meta.get("greynoise_rate_limited", 0) or 0)
    warnings = list(presenter.warnings) if presenter is not None else []
    errors = list(presenter.errors) if presenter is not None else []
    if geo_429 or gn_429 or warnings or errors:
        lines.extend(["", "### API Resilience & Alerts", ""])
        if geo_429:
            lines.append(f"- Geo/Google HTTP 429 rate-limited nodes retained: `{geo_429}`")
        if gn_429:
            lines.append(f"- GreyNoise HTTP 429 rate-limited nodes retained: `{gn_429}`")
        for msg in warnings:
            lines.append(f"- Warning: `{_md_cell(redact_text(msg))}`")
        for msg in errors:
            lines.append(f"- Error: `{_md_cell(redact_text(msg))}`")

    if ctx is not None and ctx.source_scores and (workflow == "subrank" or not ctx.candidates):
        sorted_sources = sorted(ctx.source_scores.items(), key=lambda x: x[1], reverse=True)
        lines.extend(
            [
                "",
                f"### Subscription Leaderboard (Top {min(25, len(sorted_sources))} of {len(sorted_sources)})",
                "",
                "| Rank | Source URL | Wilson Score |",
                "| --- | --- | ---: |",
            ]
        )
        for idx, (url, score) in enumerate(sorted_sources[:25], start=1):
            lines.append(f"| {idx} | `{_md_cell(redact_url(url))}` | `{score:.4f}` |")
    elif ctx is not None and ctx.candidates:
        shown = min(25, len(ctx.candidates))
        lines.extend(
            [
                "",
                f"### Top Surviving Nodes ({shown} of {len(ctx.candidates)})",
                "",
                "| # | Seq | CC | ISP | Latency | Speed | Score | Proto | ID |",
                "| --- | ---: | :---: | --- | ---: | ---: | ---: | --- | --- |",
            ]
        )
        for idx, cand in enumerate(ctx.candidates[:shown], start=1):
            seq_str = f"{cand.seq_id:04d}" if cand.seq_id is not None else "-"
            cc_str = (cand.country_code or "XX").upper()
            isp_str = _md_cell((cand.isp or "Unknown").rstrip(",")[:24])
            lat_str = f"{cand.latency_ms:.0f} ms" if cand.latency_ms is not None else "-"
            spd_val = cand.effective_speed_mbps if cand.effective_speed_mbps else cand.speed_mbps
            spd_str = f"{spd_val:.1f} M" if spd_val is not None else "-"
            score_str = f"{cand.cumulative_score} pts" if cand.cumulative_score else "0 pts"
            proto_str = _md_cell((cand.node.protocol or "-").upper())
            lines.append(
                f"| {idx} | {seq_str} | {cc_str} | {isp_str} | {lat_str} | {spd_str} | {score_str} | {proto_str} | `{cand.node_id[:8]}` |"
            )
    else:
        lines.extend(["", "### Output Status", "", "- No surviving node candidates produced in this run."])

    lines.append("")
    return "\n".join(lines)


def write_github_step_summary(
    summary_path: str | Path | None,
    ctx: PipelineContext | None,
    meta: dict[str, Any],
    presenter: CIEventSubscriber | None = None,
) -> Path | None:
    """Append generated Markdown step summary to ``summary_path`` if configured."""
    if not summary_path:
        return None
    target = Path(summary_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    markdown = build_github_step_summary_markdown(ctx=ctx, meta=meta, presenter=presenter)
    with target.open("a", encoding="utf-8") as fh:
        fh.write(markdown)
    return target
