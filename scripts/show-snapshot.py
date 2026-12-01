#!/usr/bin/env python3
"""Деталі одного знімка прогону: маніфест, еталон, знімок, висновки, метрики.

Dev-утиліта (поза замороженим src/): читає лише файли знімка, нічого не змінює.

    python3 scripts/show-snapshot.py runs/v4-lsass-01
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path


def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None


def _count_lines(path: Path) -> int:
    if not path.exists():
        return 0
    with path.open(encoding="utf-8") as fh:
        return sum(1 for _ in fh)


def _mean(xs: list[float]) -> float | None:
    return sum(xs) / len(xs) if xs else None


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Вкажи теку знімка: python3 scripts/show-snapshot.py runs/<id>", file=sys.stderr)
        return 1
    d = Path(argv[1])
    if not d.is_dir():
        print(f"Немає теки: {d}", file=sys.stderr)
        return 1

    m = _load(d / "manifest.json")
    if m is None:
        print(f"У {d} немає manifest.json — це не знімок прогону.", file=sys.stderr)
        return 1

    print(f"=== Знімок: {d.name} ===")
    print(f"  сценарій:   {m.get('scenario', '?')}")
    print(f"  вікно:      {m.get('window_start', '?')} .. {m.get('window_end', '?')} (UTC)")
    print(f"  створено:   {m.get('created_at', '?')}")
    tv = m.get("tool_versions") or {}
    if tv:
        print(f"  джерело:    {', '.join(f'{k}={v}' for k, v in tv.items())}")

    # Еталон
    gt = _load(d / "ground_truth.json") or []
    obs = [s for s in gt if s.get("observable", True)]
    print(f"\n--- Еталон (ground_truth): {len(obs)}/{len(gt)} спостережних кроків ---")
    for s in gt:
        mark = " " if s.get("observable", True) else "·"  # · = не в еталоні
        tgt = f" -> {s['target_host']}" if s.get("target_host") else ""
        print(f"  {mark} {s.get('technique_id', '?'):<12} {s.get('host', '?')}{tgt}"
              f"  актор={s.get('account') or '—'}")

    # Знімок
    n_ev = _count_lines(d / "events.ndjson")
    n_al = _count_lines(d / "alerts.ndjson")
    print(f"\n--- Знімок: {n_ev} подій, {n_al} алертів ---")
    codes: Counter = Counter()
    ep = d / "events.ndjson"
    if ep.exists():
        with ep.open(encoding="utf-8") as fh:
            for line in fh:
                try:
                    codes[str(json.loads(line).get("code", "?"))] += 1
                except ValueError:
                    pass
    if codes:
        top = ", ".join(f"{c}×{n}" for c, n in codes.most_common(8))
        print(f"  топ event.code: {top}")

    # Висновки аналізаторів
    fdir = d / "findings"
    if fdir.is_dir():
        print("\n--- Висновки аналізаторів ---")
        for adir in sorted(p for p in fdir.iterdir() if p.is_dir()):
            reps = sorted(fdir.glob(f"{adir.name}/rep*.json"))
            reps = [r for r in reps if re.fullmatch(r"rep\d+\.json", r.name)]
            counts = [len(_load(r) or []) for r in reps]
            rec = len(list(fdir.glob(f"{adir.name}/rep*.recommendations.json")))
            rng = (
                f"{min(counts)}–{max(counts)}" if counts and min(counts) != max(counts)
                else (str(counts[0]) if counts else "0")
            )
            recnote = f", рекомендацій у {rec} повт." if rec else ""
            print(f"  {adir.name:<12} {len(reps)} повт., висновків {rng}{recnote}")

    # Метрики
    mt = _load(d / "metrics.json")
    if isinstance(mt, dict) and isinstance(mt.get("analyzers"), dict):
        print("\n--- Метрики (середнє по повторах) ---")
        print(f"  {'аналізатор':<12} {'detection':>9} {'precision':>9} {'alert_prec':>10} {'N':>3}")
        for name, node in mt["analyzers"].items():
            reps = node.get("repeats") or []
            det = _mean([r["detection_rate"] for r in reps if r.get("detection_rate") is not None])
            pr = _mean([r["precision"] for r in reps if r.get("precision") is not None])
            ap = _mean([r["alert_precision"] for r in reps if r.get("alert_precision") is not None])
            f = lambda x: f"{x:.2f}" if x is not None else "—"  # noqa: E731
            print(f"  {name:<12} {f(det):>9} {f(pr):>9} {f(ap):>10} {len(reps):>3}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
