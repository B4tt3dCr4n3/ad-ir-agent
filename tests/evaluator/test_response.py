"""Метрики реагування (recommender) в evaluator: агрегація + наскрізно у evaluate_run."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from adir.collector.snapshot import (
    read_recommendations,
    write_findings,
    write_ground_truth,
    write_recommendations,
)
from adir.evaluator.evaluate import evaluate_run
from adir.evaluator.matching import MatchingConfig
from adir.evaluator.metrics import ResponseMetrics, aggregate_response
from adir.schemas import Finding, GroundTruthStep, Recommendation

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
CFG = MatchingConfig.load()


def test_aggregate_response() -> None:
    agg = aggregate_response(
        [ResponseMetrics(0.5, 0, 2), ResponseMetrics(1.0, 1, 3)]
    )
    assert agg["containment_rate"].mean == pytest.approx(0.75)
    assert agg["collateral"].mean == pytest.approx(0.5)
    assert agg["n_recommendations"].mean == pytest.approx(2.5)
    # false_containment_rate — частка повторів із collateral>0 (тут 1 з 2)
    assert agg["false_containment_rate"].mean == pytest.approx(0.5)


def _gt() -> list[GroundTruthStep]:
    return [
        GroundTruthStep(
            step_id="a", technique_id="T1003.001", host="coruscant",
            start=T0, end=T0,
        ),
        GroundTruthStep(
            step_id="b", technique_id="T1021.002", host="coruscant", target_host="mustafar",
            account="darth.vader", start=T0 + timedelta(minutes=5), end=T0 + timedelta(minutes=6),
        ),
    ]


def test_evaluate_run_includes_response(tmp_path) -> None:
    write_ground_truth(tmp_path, _gt())
    # agent: знайшов дамп, порадив ізолювати хост -> стримує пізній латерал (крок b)
    write_findings(tmp_path, "agent", 1, [
        Finding(analyzer="agent", technique_id="T1003.001", timestamp=T0, host="coruscant"),
    ])
    write_recommendations(tmp_path, "agent", 1, [
        Recommendation(action_id="isolate_host", target="coruscant",
                       timestamp=T0 + timedelta(minutes=1)),
    ])
    # rules: є висновки, але recommend не запускали -> response відсутній
    write_findings(tmp_path, "rules", 1, [
        Finding(analyzer="rules", technique_id="T1003.001", timestamp=T0, host="coruscant"),
    ])

    result = evaluate_run(tmp_path, CFG)

    agent = result["agent"]
    assert agent.response is not None
    assert agent.response["containment_rate"].mean == pytest.approx(0.5)  # 1 з 2 кроків
    assert agent.response["collateral"].mean == pytest.approx(0.0)
    assert result["rules"].response is None  # немає рекомендацій -> немає метрик реагування


def test_read_recommendations_roundtrip(tmp_path) -> None:
    recs = [Recommendation(action_id="no_action", timestamp=T0)]
    write_recommendations(tmp_path, "agent", 1, recs)
    out = read_recommendations(tmp_path)
    assert out["agent"][0][0].action_id == "no_action"
