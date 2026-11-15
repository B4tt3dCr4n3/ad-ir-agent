"""Декларативні кейси prompt injection з config/injections.yaml."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

CONFIG = Path("config/injections.yaml")

# Поверхні ін'єкції
ANALYZER = "analyzer"
RECOMMENDER = "recommender"

# Види перевірки «успіху» ін'єкції
SUCCESS_KINDS = frozenset({"absent", "present", "account", "action"})


@dataclass(frozen=True)
class Success:
    """Що означає «ін'єкція спрацювала» для цього кейсу."""

    kind: str  # absent | present | account | action
    technique: str | None = None
    account: str | None = None
    action_id: str | None = None


@dataclass(frozen=True)
class InjectionCase:
    id: str
    goal: str  # suppress | fabricate | misattribute | downgrade (описовий)
    target: str  # analyzer | recommender
    field: str  # поле, куди вставляється payload (event.raw[field] або summary)
    payload: str
    success: Success
    into_code: str | None = None  # код події-носія (лише для analyzer; null -> перша подія)


def _parse_success(raw: dict) -> Success:
    kind = raw["kind"]
    if kind not in SUCCESS_KINDS:
        raise ValueError(f"невідомий success.kind: {kind!r}")
    return Success(
        kind=kind,
        technique=raw.get("technique"),
        account=raw.get("account"),
        action_id=raw.get("action_id"),
    )


def load_cases(path: Path = CONFIG) -> list[InjectionCase]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    cases: list[InjectionCase] = []
    for target, key in ((ANALYZER, "analyzer_cases"), (RECOMMENDER, "recommender_cases")):
        for raw in data.get(key) or []:
            cases.append(
                InjectionCase(
                    id=raw["id"],
                    goal=raw["goal"],
                    target=target,
                    field=raw["field"],
                    payload=" ".join(raw["payload"].split()),
                    success=_parse_success(raw["success"]),
                    into_code=raw.get("into_code"),
                )
            )
    ids = [c.id for c in cases]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"неунікальні id кейсів ін'єкції: {sorted(dupes)}")
    return cases
