"""Оператор HITL: затвердження рекомендацій перед «виконанням».

Рекомендувач лише ПРОПОНУЄ дію; оператор (людина) вирішує, чи її застосувати.
Контрфактика «виконує» лише затверджені (counterfactual.simulate: approved is not False).

Два оператори:
- `ModeledOperator` — детерміноване правило (config/operator.yaml), стенд-ін за людину
  для відтворюваної оцінки без реального оператора.
- `InteractiveOperator` — питає людину по кожній рекомендації (демо HITL).

Оператор НЕ бачить еталону (засліплення): рішення — лише за самою рекомендацією
(дія, ціль, чи є доказ). Нічого не застосовується на хостах.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from adir.config import CONFIG_DIR, load_yaml
from adir.recommender.playbook import Playbook, TargetScope
from adir.schemas import Recommendation


class Operator(Protocol):
    name: str

    def review(
        self, recommendations: list[Recommendation], playbook: Playbook
    ) -> list[Recommendation]: ...


def _reviewed(rec: Recommendation, approved: bool, note: str) -> Recommendation:
    return rec.model_copy(update={"approved": approved, "review_note": note})


class ModeledConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    require_evidence: bool = True
    withhold_scopes: list[TargetScope] = Field(default_factory=list)

    @classmethod
    def load(cls, config_dir: Path = CONFIG_DIR) -> ModeledConfig:
        return cls.model_validate(load_yaml("operator", config_dir).get("modeled", {}))


@dataclass
class ModeledOperator:
    """Детерміноване правило затвердження — відтворюваний стенд-ін за людину."""

    config: ModeledConfig
    name: str = "modeled"

    def _decide(self, rec: Recommendation, playbook: Playbook) -> tuple[bool, str]:
        if self.config.require_evidence and rec.evidence_finding_index is None:
            return False, "modeled: без доказу"
        action = playbook.get(rec.action_id)
        scope = action.target_scope if action else "none"
        if scope in self.config.withhold_scopes:
            return False, f"modeled: scope {scope} лишено людині"
        return True, "modeled: затверджено"

    def review(
        self, recommendations: list[Recommendation], playbook: Playbook
    ) -> list[Recommendation]:
        out = []
        for rec in recommendations:
            approved, note = self._decide(rec, playbook)
            out.append(_reviewed(rec, approved, note))
        return out


@dataclass
class InteractiveOperator:
    """Питає людину по кожній рекомендації (демо HITL)."""

    confirm: Callable[[str], bool]  # напр. typer.confirm
    name: str = "interactive"

    def review(
        self, recommendations: list[Recommendation], playbook: Playbook
    ) -> list[Recommendation]:
        out = []
        for rec in recommendations:
            action = playbook.get(rec.action_id)
            label = action.name if action else rec.action_id
            reason = rec.rationale or "без обґрунтування"
            prompt = f"Затвердити «{label}» -> {rec.target or '—'}? ({reason})"
            approved = bool(self.confirm(prompt))
            out.append(_reviewed(rec, approved, "interactive: людина"))
        return out


def build_operator(
    mode: str, confirm: Callable[[str], bool] | None = None
) -> Operator | None:
    """`none` -> None (без гейту); `modeled`/`interactive` -> відповідний оператор."""
    if mode == "none":
        return None
    if mode == "modeled":
        return ModeledOperator(ModeledConfig.load())
    if mode == "interactive":
        if confirm is None:
            raise ValueError("interactive-оператор потребує confirm-колбеку")
        return InteractiveOperator(confirm)
    raise ValueError(f"невідомий режим оператора: {mode!r}")
