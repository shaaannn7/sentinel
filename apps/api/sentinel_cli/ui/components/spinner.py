"""Real-state pipeline progress reporter on stderr."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict

from rich.console import Console

from sentinel_cli.ui.glyphs import GlyphSet, get_glyphs
from sentinel_cli.ui.theme import ThemePalette


@dataclass
class StageState:
    name: str
    started_at: float
    status: str = "pending"
    detail: str = ""
    elapsed_ms: int = 0


class PipelineProgress:
    """Tracks real analysis stages and prints concise stage updates to stderr."""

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

    def start(self, name: str) -> None:
        self.stages[name] = StageState(name=name, started_at=time.perf_counter(), status="running")

    def finish(self, name: str, detail: str = "") -> None:
        now = time.perf_counter()
        st = self.stages.get(name)
        if st is None:
            st = StageState(name=name, started_at=now)
            self.stages[name] = st
        st.status = "done"
        st.detail = detail
        st.elapsed_ms = int(round((now - st.started_at) * 1000))
        if not self.quiet:
            g = self.glyphs
            suffix = f"  {detail}" if detail else f"  {st.elapsed_ms} ms"
            self.err_console.print(
                f" [{self.theme.get('ok')}]{g.check}[/] {name:<24} [{self.theme.get('text.muted')}]{suffix}[/]"
            )
