"""Завантаження й валідація фіксованого playbook."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from adir.recommender.playbook import Playbook


def test_loads_real_playbook() -> None:
    pb = Playbook.load()
    assert pb.actions, "playbook не порожній"
    assert "no_action" in pb.ids
    # базовий варіант нічого не стримує
    assert pb.get("no_action").target_scope == "none"


def test_ids_unique_and_get() -> None:
    pb = Playbook.load()
    assert len(pb.ids) == len(set(pb.ids))
    assert pb.get("disable_account").target_scope == "account"
    assert pb.get("відсутня-дія") is None


def test_rejects_duplicate_ids() -> None:
    with pytest.raises(ValidationError):
        Playbook.model_validate(
            {
                "actions": [
                    {"id": "x", "name": "a", "description": "d", "target_scope": "none"},
                    {"id": "x", "name": "b", "description": "d", "target_scope": "none"},
                ]
            }
        )


def test_rejects_unknown_field() -> None:
    with pytest.raises(ValidationError):
        Playbook.model_validate(
            {"actions": [{"id": "x", "name": "a", "description": "d",
                          "target_scope": "none", "surprise": 1}]}
        )
