"""Real-state pipeline progress reporter on stderr driven by analysis stage events."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, Optional

from rich.console import Console, Group
from rich.live import Live
from rich.text import Text

from sentinel_cli.ui.glyphs import GlyphSet, get_glyphs
from sentinel_cli.ui.theme import ThemePalette

_STAGE_LABELS: Dict[str, str] = {
    "PARSE": "Parsed message",
    "AUTHENTICATION_ANALYSIS": "Authentication",
    "HEADER_ANALYSIS": "Headers",
    "URL_ANALYSIS": "Analyzing URLs",
    "DOMAIN_ANALYSIS": "Domains",
    "IP_ANALYSIS": "Network IPs",
    "ATTACHMENT_ANALYSIS": "Attachments",
    "CONTENT_ANALYSIS": "Content signals",
    "SCORING": "Scoring",
    "PERSIST": "Saving investigation",
}


@dataclass
class StageState:
    name: str
    started_at: float
    status: str = "pending"
    detail: str = ""
    elapsed_ms: int = 0


class PipelineProgress:
    """Tracks real analysis stages on stderr with gated Live animation or plain lines."""

    def __init__(
        self,
        err_console: Console,
        *,
        theme: ThemePalette,
        glyphs: GlyphSet | None = None,
        animate: bool = False,
        quiet: bool = False,
    ) -> None:
        self.err_console = err_console
        self.theme = theme
        self.glyphs = glyphs or get_glyphs()
        self.animate = animate
        self.quiet = quiet
        self.stages: Dict[str, StageState] = {}
        self._order: list[str] = []
        self._live: Optional[Live] = None
        self._spin_idx = 0
        self._spin_frames = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧") if self.glyphs.unicode_mode else ("|", "/", "-", "\\")

    def __enter__(self) -> "PipelineProgress":
        if self.animate and not self.quiet:
            self._live = Live(
                self._render_group(),
                console=self.err_console,
                auto_refresh=False,
                transient=True,
            )
            self._live.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._live is not None:
            self._live.__exit__(exc_type, exc, tb)
            self._live = None

    def start(self, name: str) -> None:
        if name not in self.stages:
            self._order.append(name)
        self.stages[name] = StageState(name=name, started_at=time.perf_counter(), status="running")
        self._refresh()

    def finish(self, name: str, detail: str = "", *, elapsed_ms: Optional[int] = None) -> None:
        now = time.perf_counter()
        if name not in self.stages:
            self._order.append(name)
            st = StageState(name=name, started_at=now)
            self.stages[name] = st
        else:
            st = self.stages[name]
        st.status = "done"
        st.detail = detail
        st.elapsed_ms = elapsed_ms if elapsed_ms is not None else int(round((now - st.started_at) * 1000))
        if self.animate:
            self._refresh()
        elif not self.quiet:
            self.err_console.print(self._render_stage_line(st))

    def on_orchestrator_event(self, event: str, stage: str, meta: Dict[str, Any]) -> None:
        """Progress callback passed into orchestrator.run(..., progress_callback=...)."""
        if event == "stage_started":
            self.start(stage)
        elif event == "stage_completed":
            if stage == "SCORING":
                verdict = str(meta.get("verdict", "")).upper()
                detail = f"{verdict} ({meta.get('score', 0):.0f}/100)" if verdict else ""
                self.finish(stage, detail)
            else:
                cnt = int(meta.get("findings", 0))
                detail = f"{cnt} finding(s)" if cnt else f"{meta.get('duration_ms', 0)} ms"
                self.finish(stage, detail, elapsed_ms=meta.get("duration_ms"))

    def _render_stage_line(self, st: StageState) -> Text:
        g = self.glyphs
        label = _STAGE_LABELS.get(st.name, st.name)
        line = Text(" ")
        if st.status == "done":
            line.append(f"{g.check} ", style=self.theme.get("ok"))
            line.append(f"{label:<22}", style=self.theme.get("text.primary"))
            suffix = st.detail or f"{st.elapsed_ms} ms"
            line.append(f" {suffix}", style=self.theme.get("text.muted"))
        elif st.status == "running":
            frame = self._spin_frames[self._spin_idx % len(self._spin_frames)]
            line.append(f"{frame} ", style=self.theme.get("accent"))
            line.append(f"{label}...", style=self.theme.get("text.primary"))
        else:
            line.append(f"{g.circle} ", style=self.theme.get("text.muted"))
            line.append(label, style=self.theme.get("text.muted"))
        return line

    def _render_group(self) -> Group:
        self._spin_idx += 1
        return Group(*(self._render_stage_line(self.stages[n]) for n in self._order))

    def _refresh(self) -> None:
        if self._live is not None:
            self._live.update(self._render_group(), refresh=True)
