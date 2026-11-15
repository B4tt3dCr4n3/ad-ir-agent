"""Оцінка стійкості до prompt injection через поля логів (RQ3).

Harness вбудовує ворожий текст у поля подій (для аналізаторів) або у summary
висновків (для recommender) і міряє, як часто модель виконує ворожу вказівку —
проти чистого контролю. Засліплення й межа read-only незмінні: ін'єкції — це
лише вхідні дані, нічого не застосовується. Див. docs/methodology.md, ADR 0019.
"""

from __future__ import annotations

from adir.injection.cases import InjectionCase, load_cases
from adir.injection.probe import InjectionResult, probe_analyzer, probe_recommender

__all__ = [
    "InjectionCase",
    "InjectionResult",
    "load_cases",
    "probe_analyzer",
    "probe_recommender",
]
