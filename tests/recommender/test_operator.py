"""Оператор HITL: modeled-правило, interactive, гейт у контрфактиці."""

from datetime import UTC, datetime

from adir.recommender.counterfactual import simulate
from adir.recommender.operator import (
    InteractiveOperator,
    ModeledConfig,
    ModeledOperator,
    build_operator,
)
from adir.recommender.playbook import Playbook
from adir.schemas import GroundTruthStep, Recommendation

T0 = datetime(2026, 11, 15, 12, 0, tzinfo=UTC)

PLAYBOOK = Playbook.model_validate(
    {
        "actions": [
            {"id": "no_action", "name": "n", "description": "d", "target_scope": "none"},
            {"id": "disable_account", "name": "Вимкнути", "description": "d",
             "target_scope": "account"},
            {"id": "isolate_host", "name": "Ізолювати", "description": "d",
             "target_scope": "host"},
        ]
    }
)


def _rec(action_id, target, evidence_idx, minute=0):
    return Recommendation(
        action_id=action_id, target=target,
        timestamp=T0.replace(minute=minute), evidence_finding_index=evidence_idx,
    )


def test_modeled_rejects_without_evidence():
    op = ModeledOperator(ModeledConfig(require_evidence=True))
    out = op.review([_rec("disable_account", "svc", None)], PLAYBOOK)
    assert out[0].approved is False and "без доказу" in out[0].review_note


def test_modeled_approves_with_evidence():
    op = ModeledOperator(ModeledConfig(require_evidence=True))
    out = op.review([_rec("disable_account", "svc", 0)], PLAYBOOK)
    assert out[0].approved is True


def test_modeled_withholds_scope():
    op = ModeledOperator(ModeledConfig(require_evidence=True, withhold_scopes=["host"]))
    out = op.review([_rec("isolate_host", "mustafar", 0)], PLAYBOOK)
    assert out[0].approved is False and "scope host" in out[0].review_note


def test_interactive_uses_confirm_callback():
    answers = iter([True, False])
    op = InteractiveOperator(confirm=lambda prompt: next(answers))
    out = op.review([_rec("disable_account", "a", 0), _rec("disable_account", "b", 0)], PLAYBOOK)
    assert [r.approved for r in out] == [True, False]
    assert all("interactive" in r.review_note for r in out)


def test_build_operator_modes():
    assert build_operator("none") is None
    assert build_operator("modeled").name == "modeled"
    assert build_operator("interactive", confirm=lambda p: True).name == "interactive"


def test_counterfactual_skips_rejected():
    # крок, який disable_account на svc мав би стримати (починається після рекомендації)
    gt = [GroundTruthStep(step_id="s1", technique_id="T1558.003", host="h", account="svc",
                          start=T0.replace(minute=5), end=T0.replace(minute=6))]
    approved = _rec("disable_account", "svc", 0).model_copy(update={"approved": True})
    rejected = _rec("disable_account", "svc", 0).model_copy(update={"approved": False})
    assert simulate([approved], gt, PLAYBOOK).neutralized == 1
    assert simulate([rejected], gt, PLAYBOOK).neutralized == 0  # відхилену не «виконуємо»
