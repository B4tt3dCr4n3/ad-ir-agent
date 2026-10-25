"""Оцінка прогону: еталон + висновки всіх аналізаторів -> metrics.json."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

from adir.collector.snapshot import METRICS, read_findings, read_ground_truth, read_manifest
from adir.evaluator.matching import MatchingConfig, match
from adir.evaluator.metrics import AggregateMetrics, RunMetrics, aggregate, compute_run_metrics


@dataclass(frozen=True)
class AnalyzerEvaluation:
    repeats: list[RunMetrics]
    aggregate: AggregateMetrics


def evaluate_run(run_dir: Path, config: MatchingConfig) -> dict[str, AnalyzerEvaluation]:
    steps = read_ground_truth(run_dir)
    result = {}
    for analyzer, repeats in read_findings(run_dir).items():
        per_repeat = [compute_run_metrics(match(steps, findings, config)) for findings in repeats]
        result[analyzer] = AnalyzerEvaluation(per_repeat, aggregate(per_repeat))
    return result


def write_metrics(
    run_dir: Path, evaluations: dict[str, AnalyzerEvaluation], config: MatchingConfig
) -> Path:
    """metrics.json перезаписується: це похідний артефакт, не знімок."""
    manifest = read_manifest(run_dir)
    payload = {
        "run_id": manifest.run_id,
        "scenario": manifest.scenario,
        "matching_config": config.model_dump(),
        "analyzers": {name: asdict(ev) for name, ev in evaluations.items()},
    }
    path = run_dir / METRICS
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return path
