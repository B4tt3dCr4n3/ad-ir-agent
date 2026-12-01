#!/usr/bin/env python3
"""Лістинг знімків прогонів у runs/ з короткою інформацією.

Dev-утиліта (поза замороженим src/): читає лише заморожені файли знімків, нічого не змінює.

    python3 scripts/list-snapshots.py            # тека runs/ у корені репо
    python3 scripts/list-snapshots.py path/to/runs
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _count_lines(path: Path) -> int:
    if not path.exists():
        return 0
    with path.open(encoding="utf-8") as fh:
        return sum(1 for _ in fh)


def main(argv: list[str]) -> int:
    runs = Path(argv[1]) if len(argv) > 1 else ROOT / "runs"
    if not runs.is_dir():
        print(f"Немає теки прогонів: {runs}", file=sys.stderr)
        return 1

    rows = []
    for d in sorted(p for p in runs.iterdir() if p.is_dir()):
        mf = d / "manifest.json"
        if not mf.exists():
            continue
        try:
            m = json.loads(mf.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        n_ev = _count_lines(d / "events.ndjson")
        n_al = _count_lines(d / "alerts.ndjson")
        fdir = d / "findings"
        analyzers = (
            ",".join(sorted(p.name for p in fdir.iterdir() if p.is_dir()))
            if fdir.exists()
            else "—"
        )
        has_metrics = "✓" if (d / "metrics.json").exists() else " "
        ws = (m.get("window_start") or "")[:16].replace("T", " ")
        rows.append((d.name, m.get("scenario", "?"), ws, n_ev, n_al, has_metrics, analyzers))

    if not rows:
        print(f"У {runs} немає знімків (жодного manifest.json).")
        return 0

    w = max(len(r[0]) for r in rows)
    print(
        f"{'знімок':<{w}}  {'сценарій':<17} {'вікно (UTC)':<16} "
        f"{'події':>6} {'алерти':>6} {'м':>1}  аналізатори"
    )
    for name, sc, ws, ne, na, hm, an in rows:
        print(f"{name:<{w}}  {sc:<17} {ws:<16} {ne:>6} {na:>6} {hm:>1}  {an}")
    print(f"\nУсього знімків: {len(rows)}  (стовпець «м» = є metrics.json)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
