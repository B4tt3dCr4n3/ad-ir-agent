"""LLMRecommender: вибір лише з playbook, HITL, засліплення."""

from __future__ import annotations

from datetime import UTC, datetime

from adir.llm.fake import FakeLLM
from adir.recommender import build_recommender
from adir.recommender.llm_recommender import RawRecommendation, RecommendationsOutput
from adir.recommender.playbook import Playbook
from adir.schemas import Finding

PLAYBOOK = Playbook.model_validate(
    {
        "actions": [
            {"id": "no_action", "name": "n", "description": "d", "target_scope": "none"},
            {"id": "disable_account", "name": "n", "description": "d", "target_scope": "account"},
        ]
    }
)


def _finding(technique: str, account: str, minute: int) -> Finding:
    return Finding(
        analyzer="agent",
        technique_id=technique,
        timestamp=datetime(2026, 1, 1, 12, minute, tzinfo=UTC),
        host="mustafar",
        account=account,
        summary="s",
    )


def _recommender(output: RecommendationsOutput) -> tuple:
    llm = FakeLLM(responder=lambda _data: output)
    return build_recommender(llm), llm


def test_keeps_valid_drops_invalid_action() -> None:
    findings = [_finding("T1003.001", "darth.vader", 0)]
    output = RecommendationsOutput(
        recommendations=[
            RawRecommendation(action_id="disable_account", target="darth.vader",
                              evidence_finding_index=0),
            RawRecommendation(action_id="nuke_everything", target="darth.vader"),  # поза playbook
        ]
    )
    rec, _ = _recommender(output)
    result = rec.recommend(findings, PLAYBOOK)
    assert len(result) == 1  # вигадану дію відкинуто
    assert result[0].action_id == "disable_account"
    assert result[0].target == "darth.vader"
    assert result[0].requires_confirmation is True  # HITL завжди
    # час узято з Finding-тригера
    assert result[0].timestamp == findings[0].timestamp


def test_evidence_index_out_of_range_falls_back() -> None:
    findings = [_finding("T1558.003", "svc.sql", 5)]
    output = RecommendationsOutput(
        recommendations=[RawRecommendation(action_id="no_action", evidence_finding_index=99)]
    )
    rec, _ = _recommender(output)
    result = rec.recommend(findings, PLAYBOOK)
    assert result[0].evidence_finding_index is None
    assert result[0].timestamp == findings[0].timestamp  # fallback — найраніший


def test_empty_findings_no_llm_call() -> None:
    output = RecommendationsOutput(recommendations=[])
    rec, llm = _recommender(output)
    assert rec.recommend([], PLAYBOOK) == []
    assert llm.calls == []  # без висновків модель не викликається


def test_blinding_no_ground_truth_in_prompt() -> None:
    findings = [_finding("T1003.001", "darth.vader", 0)]
    output = RecommendationsOutput(recommendations=[])
    rec, llm = _recommender(output)
    rec.recommend(findings, PLAYBOOK)
    system, data = llm.calls[0].system, llm.calls[0].data
    # у підказку йдуть лише дії playbook і висновки — не еталон/вразливості
    assert "disable_account" in system
    assert "darth.vader" in data
    assert "ground_truth" not in (system + data).lower()
