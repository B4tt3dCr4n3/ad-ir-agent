from datetime import UTC, datetime

import pytest

from adir.evaluator.matching import MatchingConfig, match
from adir.evaluator.metrics import compute_run_metrics
from adir.schemas import Finding
from adir.synthetic.generator import COVERED, SCENARIOS, generate_run

T0 = datetime(2026, 10, 25, 12, 0, tzinfo=UTC)
CFG = MatchingConfig(time_tolerance_minutes=5, partial_match_weight=0.5)

KEY_EVENTS = {
    "T1558.003": ("Security", "4769"),
    "T1558.004": ("Security", "4768"),
    "T1003.001": ("Microsoft-Windows-Sysmon/Operational", "10"),
    "T1021.002": ("System", "7045"),
    "T1003.006": ("Security", "4662"),
}


def test_deterministic_by_seed():
    assert generate_run("dcsync", T0, seed=1) == generate_run("dcsync", T0, seed=1)
    assert generate_run("dcsync", T0, seed=1) != generate_run("dcsync", T0, seed=2)


def test_naive_start_rejected():
    with pytest.raises(ValueError):
        generate_run("dcsync", datetime(2026, 10, 25))


@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_events_inside_window_and_sorted(scenario):
    run = generate_run(scenario, T0)
    times = [e.timestamp for e in run.events]
    assert times == sorted(times)
    assert all(run.manifest.window_start <= t <= run.manifest.window_end for t in times)
    assert len({e.event_id for e in run.events}) == len(run.events)
    assert all(
        run.manifest.window_start <= s.start < s.end <= run.manifest.window_end for s in run.steps
    )


@pytest.mark.parametrize("scenario", sorted(set(SCENARIOS) - {"benign"}))
def test_key_events_present_inside_each_step(scenario):
    run = generate_run(scenario, T0)
    for s in run.steps:
        if not s.observable:
            continue
        channel, code = KEY_EVENTS[s.technique_id]
        assert any(
            e.channel == channel and e.code == code and s.start <= e.timestamp <= s.end
            for e in run.events
        ), s.technique_id


def test_alerts_only_for_covered_techniques():
    for scenario in SCENARIOS:
        run = generate_run(scenario, T0)
        expected = {s.technique_id for s in run.steps} & COVERED
        assert {t for a in run.alerts for t in a.technique_ids} == expected


def test_benign_has_no_steps_or_alerts():
    run = generate_run("benign", T0)
    assert run.steps == [] and run.alerts == [] and run.events


def test_alerts_as_findings_end_to_end():
    run = generate_run("lsass_psexec", T0)
    findings = [
        Finding(
            analyzer="rules", technique_id=t, timestamp=a.timestamp, host=a.host, account=a.account
        )
        for a in run.alerts
        for t in a.technique_ids
    ]
    m = compute_run_metrics(match(run.steps, findings, CFG))
    assert m.detection_rate == 1.0
    assert m.host_accuracy == 1.0 and m.precision == 1.0
    # Алерт PsExec — на хості-цілі, тож сувора атрибуція зараховує лише LSASS
    assert m.source_host_accuracy == 0.5
