"""Генерація HTML-звіту з metrics.json кількох прогонів.

Звіт зіставляє аналізатори (rules / single_pass / agent) за прогонами й
техніками. Самодостатній HTML (стилі вбудовані, без зовнішніх CDN) — артефакт
для записки.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from adir.collector.snapshot import METRICS

TEMPLATES_DIR = Path(__file__).parent / "templates"

# Порядок аналізаторів у таблицях: baseline -> LLM
ANALYZER_ORDER = ("rules", "single_pass", "agent", "hybrid")

# Метрики для таблиці прогону: (ключ у metrics, підпис, True якщо «частка» 0..1)
METRIC_ROWS = (
    ("detection_rate", "Detection rate (з частковими)", True),
    ("strict_detection_rate", "Strict detection (повні збіги)", True),
    ("precision", "Precision (technique-level)", True),
    ("alert_precision", "Precision (alert-level, без per-technique роздуття)", True),
    ("relevant_alerts", "Релевантних техніці алертів", False),
    ("tooling_alerts", "Tooling/шумових алертів (не сигнатура техніки)", False),
    ("false_positives", "Хибні спрацювання (technique-level)", False),
    ("false_alarm_rate", "FPR (частка прогонів із хибним висновком)", True),
    ("n_findings", "Усього висновків", False),
    ("host_accuracy", "Атрибуція хоста", True),
    ("source_host_accuracy", "Атрибуція хоста (сувора)", True),
    ("account_accuracy", "Атрибуція акаунта", True),
)

# Метрики реагування (recommender): (ключ, підпис, True якщо «частка» 0..1)
RESPONSE_ROWS = (
    ("containment_rate", "Containment (стримано кроків)", True),
    ("collateral", "Collateral (хибні дії)", False),
    ("false_containment_rate", "FPR реагування (частка прогонів із хибним стримуванням)", True),
    ("n_recommendations", "Рекомендацій", False),
)

# Вартість (ADR 0015): (стадія, ключ, підпис, знаків після коми)
COST_ROWS = (
    ("cost", "wall_seconds", "Час аналізу за прогін, с", 1),
    ("cost", "total_tokens", "Токенів аналізу за прогін", 0),
    ("cost", "llm_calls", "Викликів LLM за прогін", 1),
    ("recommend_cost", "wall_seconds", "Час рекомендації, с", 1),
    ("recommend_cost", "total_tokens", "Токенів рекомендації", 0),
)


def _fmt_num(summary: dict | None, digits: int) -> str:
    if not summary or summary.get("mean") is None:
        return "—"
    body = f"{summary['mean']:.{digits}f}"
    if summary.get("std") is not None:
        body += f" ± {summary['std']:.{digits}f}"
    return body


# Клас покриття сценарію (стабільний слаг -> для CSS і підпису). «Очікувано» —
# бо це гіпотеза про покриття правилами, яку перевіряємо емпірично (див. scope.md).
COVERAGE_LABEL = {
    "weak": "очікувано слабке покриття",
    "strong": "очікувано сильне покриття",
    "benign": "фон (без атак)",
}
SCENARIO_COVERAGE = {
    "kerberoasting": "weak",
    "kerberoasting_rc4": "weak",
    "asrep": "weak",
    "asrep_roasting": "weak",
    "lsass_lateral": "strong",
    "lsass_psexec": "strong",
    "dcsync": "strong",
    "benign": "benign",
}


def _fmt(summary: dict | None, ratio: bool) -> str:
    if not summary or summary.get("mean") is None:
        return "—"
    mean = summary["mean"]
    std = summary.get("std")
    body = f"{mean:.2f}" if ratio else (f"{mean:.0f}" if std is None else f"{mean:.1f}")
    if std is not None:
        body += f" ± {std:.2f}"
    return body


def _run_context(metrics: dict) -> dict:
    analyzers = [a for a in ANALYZER_ORDER if a in metrics["analyzers"]]
    aggs = {a: metrics["analyzers"][a]["aggregate"] for a in analyzers}

    rows = []
    for key, label, ratio in METRIC_ROWS:
        rows.append(
            {"label": label, "cells": [_fmt(aggs[a]["metrics"].get(key), ratio) for a in analyzers]}
        )

    techniques = sorted({t for a in analyzers for t in aggs[a]["per_technique"]})
    tech_rows = [
        {"tid": t, "cells": [_fmt(aggs[a]["per_technique"].get(t), True) for a in analyzers]}
        for t in techniques
    ]

    # Реагування (recommender): None, якщо для аналізатора немає рекомендацій
    resp = {a: metrics["analyzers"][a].get("response") for a in analyzers}
    has_response = any(resp.values())
    response_rows = [
        {
            "label": label,
            "cells": [_fmt(resp[a].get(key) if resp[a] else None, ratio) for a in analyzers],
        }
        for key, label, ratio in RESPONSE_ROWS
    ]

    # Вартість: None, якщо прогони зроблено до обліку часу й токенів
    entries = {a: metrics["analyzers"][a] for a in analyzers}
    has_cost = any(e.get("cost") for e in entries.values())
    cost_rows = [
        {
            "label": label,
            "cells": [_fmt_num((entries[a].get(stage) or {}).get(key), d) for a in analyzers],
        }
        for stage, key, label, d in COST_ROWS
    ]

    coverage = SCENARIO_COVERAGE.get(metrics["scenario"])
    n_runs = max((aggs[a]["n_runs"] for a in analyzers), default=0)
    return {
        "run_id": metrics["run_id"],
        "scenario": metrics["scenario"],
        "kind": COVERAGE_LABEL.get(coverage, "—"),
        "kind_class": coverage or "unknown",  # стабільний клас для CSS (не з тексту підпису)
        "n_runs": n_runs,
        "analyzers": analyzers,
        "rows": rows,
        "technique_rows": tech_rows,
        "has_response": has_response,
        "response_rows": response_rows,
        "has_cost": has_cost,
        "cost_rows": cost_rows,
    }


def build_report(run_dirs: list[Path]) -> str:
    runs = []
    matching_config = None
    for run_dir in run_dirs:
        path = run_dir / METRICS
        if not path.exists():
            continue
        metrics = json.loads(path.read_text(encoding="utf-8"))
        matching_config = matching_config or metrics.get("matching_config")
        runs.append(_run_context(metrics))

    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "j2"]),
    )
    template = env.get_template("report.html.j2")
    return template.render(
        generated=datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        runs=runs,
        matching_config=matching_config,
    )


def write_report(run_dirs: list[Path], output: Path) -> Path:
    output.write_text(build_report(run_dirs), encoding="utf-8")
    return output
