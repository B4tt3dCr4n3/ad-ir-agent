from datetime import UTC, datetime, timedelta

import pytest

from adir.evaluator.matching import (
    MatchingConfig,
    MatchLevel,
    match,
    normalize_account,
    normalize_host,
)
from adir.schemas import Finding, GroundTruthStep

T0 = datetime(2026, 10, 25, 12, 0, tzinfo=UTC)
CFG = MatchingConfig(time_tolerance_minutes=5, partial_match_weight=0.5)


def step(technique="T1558.003", start=T0, minutes=1, **kw):
    kw.setdefault("host", "srv01")
    kw.setdefault("account", "user.alpha")
    return GroundTruthStep(
        step_id="s1",
        technique_id=technique,
        start=start,
        end=start + timedelta(minutes=minutes),
        **kw,
    )


def finding(technique="T1558.003", at=T0, **kw):
    kw.setdefault("host", "srv01")
    kw.setdefault("account", "user.alpha")
    return Finding(analyzer="test", technique_id=technique, timestamp=at, **kw)


def test_full_match_with_correct_attribution():
    r = match([step()], [finding()], CFG)
    s = r.steps[0]
    assert (s.level, s.score, s.host_correct, s.account_correct) == (
        MatchLevel.FULL,
        1.0,
        True,
        True,
    )
    assert not r.findings[0].hallucinated


@pytest.mark.parametrize(("claimed", "actual"), [("T1558", "T1558.003"), ("T1558.003", "T1558")])
def test_parent_technique_is_partial(claimed, actual):
    r = match([step(actual)], [finding(claimed)], CFG)
    assert r.steps[0].level is MatchLevel.PARTIAL
    assert r.steps[0].score == 0.5


def test_sibling_subtechnique_configurable():
    s, f = step("T1558.003"), finding("T1558.004")
    assert match([s], [f], CFG).steps[0].level is None
    assert match([s], [f], CFG).findings[0].hallucinated
    siblings = CFG.model_copy(update={"partial_match_siblings": True})
    assert match([s], [f], siblings).steps[0].level is MatchLevel.PARTIAL


def test_time_tolerance_boundaries():
    s = step(minutes=1)
    inside = [T0 - timedelta(minutes=5), T0 + timedelta(minutes=6)]
    outside = [T0 - timedelta(minutes=5, seconds=1), T0 + timedelta(minutes=6, seconds=1)]
    for at in inside:
        assert match([s], [finding(at=at)], CFG).steps[0].level is MatchLevel.FULL
    for at in outside:
        r = match([s], [finding(at=at)], CFG)
        assert r.steps[0].level is None and r.findings[0].hallucinated


def test_unrelated_technique_is_hallucinated():
    r = match([step()], [finding("T1003.001")], CFG)
    assert r.steps[0].level is None
    assert r.findings[0].hallucinated


def test_duplicates_not_penalized_and_best_finding_chosen():
    early_partial = finding("T1558", at=T0)
    late_full_wrong_host = finding(at=T0 + timedelta(seconds=30), host="dc01")
    later_full_right_host = finding(at=T0 + timedelta(seconds=40))
    r = match([step()], [early_partial, late_full_wrong_host, later_full_right_host], CFG)
    s = r.steps[0]
    # Повний збіг важливіший за часовий; серед повних — найраніший, навіть якщо хост хибний
    assert s.level is MatchLevel.FULL
    assert s.finding == late_full_wrong_host
    assert s.host_correct is False
    assert not any(f.hallucinated for f in r.findings)


def test_target_host_accepted_by_config():
    s = step("T1003.006", host="srv01", target_host="dc01")
    f = finding("T1003.006", host="DC01.corp.local")
    assert match([s], [f], CFG).steps[0].host_correct is True
    assert match([s], [f], CFG).steps[0].source_host_correct is False
    strict = MatchingConfig.model_validate(
        {**CFG.model_dump(), "attribution": {"accept_target_host": False}}
    )
    assert match([s], [f], strict).steps[0].host_correct is False


def test_missing_attribution():
    r = match([step(account=None)], [finding(host=None, account="x")], CFG)
    assert r.steps[0].host_correct is False
    assert r.steps[0].account_correct is None


def test_normalization():
    assert normalize_host(" DC01.corp.local ") == "dc01"
    assert normalize_account(r"CORP\User.Alpha") == "user.alpha"
    assert normalize_account("User.Alpha@corp.local") == "user.alpha"


def test_config_loads_from_repo():
    cfg = MatchingConfig.load()
    assert cfg.time_tolerance == timedelta(minutes=cfg.time_tolerance_minutes)
