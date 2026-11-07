"""Фіксований playbook дій стримування (config/playbook.yaml).

Recommender обирає дію ЛИШЕ з цього переліку — як білий список Event ID у
фільтрі подій. Виконання не застосовується на хостах: ефект моделюється
контрфактично (counterfactual.py).
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from adir.config import CONFIG_DIR, load_yaml
from adir.schemas import TechniqueId

# До чого застосовується дія (визначає, як контрфактика шукає цілі в еталоні)
TargetScope = Literal["account", "host", "session", "none"]


class PlaybookAction(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    name: str
    description: str
    target_scope: TargetScope
    reversible: bool = True
    techniques: list[TechniqueId] = Field(default_factory=list)


class Playbook(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    actions: list[PlaybookAction] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unique_ids(self) -> Playbook:
        ids = [a.id for a in self.actions]
        if len(ids) != len(set(ids)):
            raise ValueError("дублікати id у playbook")
        return self

    @classmethod
    def load(cls, config_dir: Path = CONFIG_DIR) -> Playbook:
        return cls.model_validate(load_yaml("playbook", config_dir))

    @property
    def ids(self) -> tuple[str, ...]:
        return tuple(a.id for a in self.actions)

    def get(self, action_id: str) -> PlaybookAction | None:
        return next((a for a in self.actions if a.id == action_id), None)
