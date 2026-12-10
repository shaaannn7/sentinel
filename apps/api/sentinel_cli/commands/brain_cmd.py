"""brain command handler with clean design tokens and stderr progress."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from sentinel_cli.ui.glyphs import get_glyphs
from sentinel_cli.ui.safe import safe_str
from sentinel_cli.ui.theme import ThemePalette


def run_brain(
    console: Console,
    err_console: Console,
    *,
    theme: ThemePalette,
    action: str = "status",
    output_mode: str = "table",
) -> int:
    act = (action or "status").strip().lower()
    g = get_glyphs()

    if act == "status":
        meta_path = Path(__file__).resolve().parents[2] / "app" / "brain" / "ml" / "model_meta.json"
        if not meta_path.exists():
            if output_mode == "json":
                sys.stdout.write(json.dumps({"trained": False, "path": str(meta_path)}, indent=2) + "\n")
                return 0
            console.print(
                f"[{theme.get('warn')}]{g.bang} Brain model not trained yet.[/] Run: sentinel brain train"
            )
            return 0

        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception as exc:
            err_console.print(f"[{theme.get('error')}]{g.cross} Could not read model metadata ({meta_path}): {exc}[/]")
            return 1

        mem_stats: dict = {}
        try:
            from app.brain.memory.store import MemoryStore
            mem_stats = MemoryStore.get().stats()
        except Exception:
            pass

        if output_mode == "json":
            sys.stdout.write(json.dumps({"trained": True, "metadata": meta, "memory": mem_stats}, indent=2) + "\n")
            return 0

        if output_mode == "plain":
            acc = meta.get("accuracy", 0)
            f1 = meta.get("macro_f1", 0)
            sys.stdout.write(f"trained\t{meta.get('trained_at', '-')}\tacc={acc:.4f}\tf1={f1:.4f}\n")
            return 0

        console.print(f" [bold {theme.get('text.primary')}]SENTINEL Brain ML & Threat Memory[/]")
        tbl = Table(box=None, show_header=False, padding=(0, 2))
        tbl.add_column("Key", style=theme.get("text.muted"), width=20, no_wrap=True)
        tbl.add_column("Value", style=theme.get("text.primary"))
        tbl.add_row("Trained At", safe_str(meta.get("trained_at", "-"), defang=False))
        tbl.add_row("Accuracy", f"{float(meta.get('accuracy', 0)):.4f} ({float(meta.get('accuracy', 0)) * 100:.2f}%)")
        tbl.add_row("Macro F1", f"{float(meta.get('macro_f1', 0)):.4f}")
        tbl.add_row("Train / Test", f"{meta.get('n_train', '-')} / {meta.get('n_test', '-')}")
        tbl.add_row("Features", str(meta.get("n_features", "-")))
        tbl.add_row("Threat Senders", str(mem_stats.get("threat_senders", 0)))
        tbl.add_row("Threat Domains", str(mem_stats.get("threat_domains", 0)))
        tbl.add_row("Threat URLs", str(mem_stats.get("threat_url_patterns", 0)))
        console.print(tbl)

        per_class = meta.get("per_class") or {}
        if per_class:
            console.print()
            ctbl = Table(box=None, show_header=True, header_style=f"bold {theme.get('text.muted')}", padding=(0, 2))
            ctbl.add_column("Class", width=12, no_wrap=True)
            ctbl.add_column("Precision", justify="right", width=10)
            ctbl.add_column("Recall", justify="right", width=10)
            ctbl.add_column("F1", justify="right", width=10)
            for cls_name, sc in per_class.items():
                ctbl.add_row(
                    safe_str(cls_name, defang=False),
                    f"{sc.get('precision', 0):.3f}",
                    f"{sc.get('recall', 0):.3f}",
                    f"{sc.get('f1', 0):.3f}",
                )
            console.print(ctbl)
        return 0

    if act in ("train", "retrain"):
        err_console.print(f"[{theme.get('accent')}]{g.pointer} Training SENTINEL Brain ensemble...[/]")
        from app.brain.orchestrator import Brain

        meta = Brain.retrain(n_per_class=3000)
        console.print(
            f"[{theme.get('ok')}]{g.check} Brain trained: accuracy={meta.get('accuracy', 0):.4f}, "
            f"macro_f1={meta.get('macro_f1', 0):.4f}[/]"
        )
        return 0

    if act == "download":
        err_console.print(f"[{theme.get('accent')}]{g.pointer} Downloading public phishing/ham corpora...[/]")
        from app.brain.training.download_corpus import corpus_size, download_all

        stats = download_all(quick=False, verbose=False)
        size = corpus_size()
        console.print(f"[{theme.get('ok')}]{g.check} Corpus ready: ham={size['ham']}, spam={size['spam']}, errors={len(stats.errors)}[/]")
        return 0

    err_console.print(
        f"[{theme.get('error')}]{g.cross} Unknown brain action '{action}'. Use: status | train | retrain | download[/]"
    )
    return 1
