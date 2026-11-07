"""Контрфактична модель: що дія змінила б на еталоні."""

from __future__ import annotations

from datetime import UTC, datetime

from adir.recommender.counterfactual import simulate
from adir.recommender.playbook import Playbook
from adir.schemas import GroundTruthStep, Recommendation

PLAYBOOK = Playbook.model_validate(
    {
        "actions": [
            {"id": "no_action", "name": "n", "description": "d", "target_scope": "none"},
            {"id": "disable_account", "name": "n", "description": "d", "target_scope": "account"},
            {"id": "isolate_host", "name": "n", "description": "d", "target_scope": "host"},
        ]
    }
)


def _ts(minute: int) -> datetime:
    return datetime(2026, 1, 1, 12, minute, tzinfo=UTC)


# Ланцюг: дамп LSASS (12:00) -> бічний рух на tatooine (12:05), обидва від darth.vader
GT = [
    GroundTruthStep(
        step_id="s1", technique_id="T1003.001", host="mustafar",
        account="darth.vader", start=_ts(0), end=_ts(1),
    ),
    GroundTruthStep(
        step_id="s2", technique_id="T1021.002", host="mustafar", target_host="tatooine",
        account="darth.vader", start=_ts(5), end=_ts(6),
    ),
]


def _rec(action_id: str, target: str, minute: int) -> Recommendation:
    return Recommendation(action_id=action_id, target=target, timestamp=_ts(minute))


def test_disable_account_contains_later_step_not_the_detected_one() -> None:
    # Виявили дамп -> вимкнули акаунт о 12:01: пізній бічний рух (12:05) стримано,
    # уже виконаний дамп (12:00) — ні.
    cf = simulate([_rec("disable_account", "darth.vader", 1)], GT, PLAYBOOK)
    assert cf.neutralized == 1
    assert cf.total_observable == 2
    assert cf.containment_rate == 0.5
    assert cf.collateral == 0


def test_host_scope_matches_target_host() -> None:
    cf = simulate([_rec("isolate_host", "tatooine", 1)], GT, PLAYBOOK)
    assert cf.neutralized == 1  # s2 має target_host=tatooine


def test_no_action_neutralizes_nothing_without_collateral() -> None:
    cf = simulate([_rec("no_action", "darth.vader", 0)], GT, PLAYBOOK)
    assert cf.neutralized == 0
    assert cf.collateral == 0  # «не діяти» — не хибна дія


def test_wrong_target_is_collateral() -> None:
    cf = simulate([_rec("disable_account", "innocent.user", 0)], GT, PLAYBOOK)
    assert cf.neutralized == 0
    assert cf.collateral == 1  # дію вжито, але в атаку не влучили


def test_too_late_contains_nothing() -> None:
    cf = simulate([_rec("disable_account", "darth.vader", 10)], GT, PLAYBOOK)
    assert cf.neutralized == 0
    assert cf.collateral == 1


def test_observable_filter() -> None:
    gt = [*GT, GroundTruthStep(
        step_id="s3", technique_id="T1558.003", host="hoth",
        account="darth.vader", start=_ts(8), end=_ts(9), observable=False,
    )]
    cf = simulate([_rec("disable_account", "darth.vader", 1)], gt, PLAYBOOK)
    assert cf.total_observable == 2  # неспостережний крок не рахується
