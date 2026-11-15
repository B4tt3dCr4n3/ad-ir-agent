"""Оцінка прогону: еталон + висновки всіх аналізаторів -> metrics.json."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

from adir.collector.snapshot import (
    METRICS,
    read_costs,
    read_findings,
    read_ground_truth,
    read_manifest,
    read_recommendations,
)
from adir.evaluator.matching import MatchingConfig, match
from adir.evaluator.metrics import (
    AggregateMetrics,
    ResponseMetrics,
    RunMetrics,
    Summary,
    aggregate,
    aggregate_cost,
    aggregate_response,
    compute_run_metrics,
)
from adir.recommender.counterfactual import CounterfactualResult, simulate
from adir.recommender.playbook import Playbook


@dataclass(frozen=True)
class AnalyzerEvaluation:
    repeats: list[RunMetrics]
    aggregate: AggregateMetrics
    # Реагування: None, якщо для аналізатора немає рекомендацій (recommend не запускали)
    response_repeats: list[ResponseMetrics] | None = None
    response: dict[str, Summary] | None = None
    # Вартість (час, токени; ADR 0015): None, якщо прогони зроблено до обліку вартості
    cost: dict[str, Summary] | None = None
    recommend_cost: dict[str, Summary] | None = None


def _response_metrics(cf: CounterfactualResult) -> ResponseMetrics:
    return ResponseMetrics(cf.containment_rate, cf.collateral, cf.recommendations)


def evaluate_run(run_dir: Path, config: MatchingConfig) -> dict[str, AnalyzerEvaluation]:
    steps = read_ground_truth(run_dir)
    recs_by_analyzer = read_recommendations(run_dir)
    playbook = Playbook.load() if recs_by_analyzer else None
    costs = read_costs(run_dir)
    recommend_costs = read_costs(run_dir, "recommend")
    result = {}
    for analyzer, repeats in read_findings(run_dir).items():
        per_repeat = [compute_run_metrics(match(steps, findings, config)) for findings in repeats]
        rec_reps = recs_by_analyzer.get(analyzer)
        response_repeats = response = None
        if rec_reps:
            response_repeats = [_response_metrics(simulate(r, steps, playbook)) for r in rec_reps]
            response = aggregate_response(response_repeats)
        cost = aggregate_cost(costs[analyzer]) if analyzer in costs else None
        rcost = aggregate_cost(recommend_costs[analyzer]) if analyzer in recommend_costs else None
        result[analyzer] = AnalyzerEvaluation(
            per_repeat, aggregate(per_repeat), response_repeats, response, cost, rcost
        )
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
