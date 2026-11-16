from datetime import timedelta

import pytest

from adir.evaluator.matching import match
from adir.evaluator.metrics import aggregate, compute_run_metrics, summarize
from tests.evaluator.test_matching import CFG, T0, finding, step


def test_partial_and_strict_detection():
    steps = [step("T1558.003"), step("T1003.001", start=T0 + timedelta(minutes=30))]
    findings = [finding("T1558"), finding("T1003.001", at=T0 + timedelta(minutes=30))]
    m = compute_run_metrics(match(steps, findings, CFG))
    assert m.detection_rate == pytest.approx(0.75)
    assert m.strict_detection_rate == pytest.approx(0.5)
    assert m.per_technique == {"T1003.001": 1.0, "T1558.003": 0.5}
    assert m.precision == 1.0 and m.false_positives == 0


def test_unobservable_step_excluded_but_not_hallucinated():
    crack = step("T1110.002", observable=False)
    m = compute_run_metrics(match([step(), crack], [finding(), finding("T1110.002")], CFG))
    assert m.detection_rate == 1.0
    assert "T1110.002" not in m.per_technique
    assert m.false_positives == 0


def test_benign_window():
    m = compute_run_metrics(match([], [finding(), finding("T1003.006")], CFG))
    assert m.detection_rate is None and m.host_accuracy is None
    assert m.false_positives == 2 and m.precision == 0.0


def test_no_findings():
    m = compute_run_metrics(match([step()], [], CFG))
    assert m.detection_rate == 0.0
    assert m.precision is None and m.host_accuracy is None


def test_summarize():
    s = summarize([1.0, 0.5, None, 0.0])
    assert (s.mean, s.n) == (0.5, 3)
    assert s.std == pytest.approx(0.5)
    one = summarize([0.7])
    assert (one.mean, one.std, one.n) == (0.7, None, 1)
    assert summarize([None]).n == 0


def test_aggregate_repeats():
    hit = compute_run_metrics(match([step()], [finding()], CFG))
    miss = compute_run_metrics(match([step()], [], CFG))
    agg = aggregate([hit, hit, miss])
    assert agg.n_runs == 3
    assert agg.metrics["detection_rate"].mean == pytest.approx(2 / 3)
    assert agg.metrics["precision"].n == 2
    assert agg.per_technique["T1558.003"].n == 3


def test_false_alarm_rate():
    # benign-повтор (усі Finding хибні) + два чисті (0 хибних) -> FPR = 1/3
    benign = compute_run_metrics(match([], [finding()], CFG))
    clean = compute_run_metrics(match([step()], [finding()], CFG))
    agg = aggregate([benign, clean, clean])
    assert agg.metrics["false_alarm_rate"].mean == pytest.approx(1 / 3)
    # на чистому benign-наборі (усі 3 повтори хибні) FPR = 1.0
    assert aggregate([benign, benign]).metrics["false_alarm_rate"].mean == 1.0


def test_alert_level_precision_groups_by_alert():
    # alert_id у evidence -> висновки одного алерту згортаються в один «алерт» (ADR 0023)
    steps = [step("T1558.003")]
    findings = [
        finding("T1558.003", evidence_event_ids=["a1"]),  # збіг
        finding("T1003.006", evidence_event_ids=["a1"]),  # вигаданий, той самий алерт
        finding("T1003.006", evidence_event_ids=["a2"]),  # вигаданий, окремий алерт
    ]
    m = compute_run_metrics(match(steps, findings, CFG))
    assert m.precision == pytest.approx(1 / 3) and m.false_positives == 2  # technique-level
    assert m.n_alerts == 2 and m.relevant_alerts == 1 and m.tooling_alerts == 1
    assert m.alert_precision == pytest.approx(0.5)  # a1 релевантний, a2 tooling


def test_alert_level_equals_technique_without_alert_id():
    # LLM-висновки без alert_id -> alert_precision == technique precision
    fs = [finding("T1558.003"), finding("T1003.006")]
    m = compute_run_metrics(match([step("T1558.003")], fs, CFG))
    assert m.n_alerts == 2 and m.alert_precision == pytest.approx(0.5) == m.precision
