"""Вибір дії стримування з фіксованого playbook; HITL; контрфактична оцінка."""

from __future__ import annotations

from adir.llm.base import LLMClient
from adir.recommender.base import Recommender
from adir.recommender.llm_recommender import LLMRecommender
from adir.recommender.playbook import Playbook, PlaybookAction

RECOMMENDER_NAME = "llm"

__all__ = [
    "LLMRecommender",
    "Playbook",
    "PlaybookAction",
    "Recommender",
    "RECOMMENDER_NAME",
    "build_recommender",
]


def build_recommender(llm: LLMClient) -> Recommender:
    """Поки єдина реалізація — LLM поверх фіксованого playbook."""
    return LLMRecommender(llm)
