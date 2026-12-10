"""Delivery path compact summary and vertical hop timeline component."""

from __future__ import annotations

import ipaddress
from datetime import datetime
from email.utils import parsedate_to_datetime
from typing import Any, Iterable, Optional

from rich.console import Group
from rich.text import Text

from sentinel_cli.ui.glyphs import GlyphSet, get_glyphs
from sentinel_cli.ui.layout import truncate_text
from sentinel_cli.ui.safe import safe_str
from sentinel_cli.ui.theme import ThemePalette


def _parse_ts(raw: Optional[str]) -> Optional[datetime]:
    if not raw:
        return None
    try:
        return parsedate_to_datetime(raw)
    except Exception:
        try:
            return datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except Exception:
            return None


def _is_private_ip(ip_str: Optional[str]) -> bool:
    if not ip_str:
        return False
    try:
        return ipaddress.ip_address(ip_str.strip("[]")).is_private
    except ValueError:
        return False


def render_delivery_summary(
    hops: Iterable[Any],
    *,
    theme: ThemePalette,
    glyphs: GlyphSet | None = None,
    defang: bool = True,
) -> Text:
    """Render a compact one-line delivery summary."""
    g = glyphs or get_glyphs()
    hop_list = list(hops or [])
    if not hop_list:
        return Text("none", style=theme.get("text.muted"))

    arrow = " -> " if not g.unicode_mode else " \u2192 "
    names: list[str] = []
    parsed_times: list[Optional[datetime]] = []

    for hop in hop_list:
        by_host = safe_str(
            getattr(hop, "by_host", None) or getattr(hop, "from_host", None) or "?",
            defang=defang,
        )
        names.append(by_host[:22])
        parsed_times.append(_parse_ts(getattr(hop, "timestamp", None)))

    if len(names) > 4:
        path_str = f"{names[0]}{arrow}...{arrow}{names[-1]}"
    else:
        path_str = arrow.join(names)

    out = Text()
    out.append(path_str, style=theme.get("text.primary"))
    out.append(f"  {len(hop_list)} hop{'s' if len(hop_list) != 1 else ''}", style=theme.get("text.muted"))

    valid_ts = [dt for dt in parsed_times if dt is not None]
    if len(valid_ts) >= 2:
        total_secs = (valid_ts[-1] - valid_ts[0]).total_seconds()
        if total_secs >= 0:
            out.append(f" {g.bullet} {total_secs:.1f} s", style=theme.get("text.muted"))
    return out


def render_delivery_timeline(
    hops: Iterable[Any],
    *,
    width: int = 80,
    theme: ThemePalette,
    glyphs: GlyphSet | None = None,
    defang: bool = True,
) -> Group:
    """Render a vertical delivery timeline with per-hop delays and anomaly flags."""
    g = glyphs or get_glyphs()
    hop_list = list(hops or [])
    if not hop_list:
        return Group(Text(" No delivery hops recorded.", style=theme.get("text.muted")))

    lines: list[Text] = []
    prev_dt: Optional[datetime] = None

    for idx, hop in enumerate(hop_list):
        hop_num = getattr(hop, "hop_number", idx + 1)
        from_h = truncate_text(safe_str(getattr(hop, "from_host", None) or "unknown", defang=defang), max(16, width // 4))
        by_h = truncate_text(safe_str(getattr(hop, "by_host", None) or "unknown", defang=defang), max(16, width // 4))
        ip_raw = getattr(hop, "ip_address", None)
        ip_disp = safe_str(ip_raw, defang=defang) if ip_raw else "no IP"
        ts_raw = getattr(hop, "timestamp", None)
        dt = _parse_ts(ts_raw)

        anomalies: list[str] = []
        delay_str = ""
        if prev_dt is not None and dt is not None:
            delta = (dt - prev_dt).total_seconds()
            if delta < 0:
                anomalies.append(f"{g.bang} clock skew ({delta:.0f}s)")
            elif delta > 300:
                anomalies.append(f"{g.bang} gap +{delta:.0f}s")
            else:
                delay_str = f"+{delta:.1f}s"

        if _is_private_ip(ip_raw) and idx > 0:
            anomalies.append(f"{g.bang} private IP in path")

        if dt is not None:
            prev_dt = dt

        is_last = idx == len(hop_list) - 1
        marker = g.corner_bl if is_last else g.bullet
        row = Text()
        row.append(f"  {marker} ", style=theme.get("warn") if anomalies else theme.get("accent"))
        row.append(f"#{hop_num:<2} ", style=theme.get("text.muted"))
        row.append(from_h, style=theme.get("text.secondary"))
        row.append(" -> " if not g.unicode_mode else " \u2192 ", style=theme.get("text.muted"))
        row.append(by_h, style=f"bold {theme.get('text.primary')}")
        row.append(f" [{ip_disp}]", style=theme.get("text.muted"))
        if delay_str:
            row.append(f"  {delay_str}", style=theme.get("ok"))
        if anomalies:
            row.append(f"  {' · '.join(anomalies)}", style=theme.get("warn"))
        lines.append(row)

        if not is_last:
            pipe = Text(f"  {g.v_line}", style=theme.get("border.subtle"))
            if ts_raw:
                pipe.append(f"   {safe_str(ts_raw, defang=False)}", style=theme.get("text.muted"))
            lines.append(pipe)

    return Group(*lines)
