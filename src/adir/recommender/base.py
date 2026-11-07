"""Спільний інтерфейс рекомендувачів.

Рекомендувач отримує ЛИШЕ висновки розслідування (Finding) і фіксований playbook
— без еталону (засліплення: еталон лише для оцінки, docs/methodology.md). Вихід —
Recommendation з requires_confirmation=True (human-in-the-loop); нічого не
застосовується на хостах.
"""

from __future__ import annotations

from typing import Protocol

from adir.recommender.playbook import Playbook
from adir.schemas import Finding, Recommendation


class Recommender(Protocol):
    name: str

    def recommend(
        self, findings: list[Finding], playbook: Playbook
    ) -> list[Recommendation]: ...
