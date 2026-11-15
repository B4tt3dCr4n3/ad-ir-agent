"""Контракти даних між шарами (див. docs/decisions/0002-stack-and-data-contracts.md).

Усі шари обмінюються лише цими моделями: orchestrator пише GroundTruthStep,
collector — Event/Alert, аналізатори — Finding, evaluator читає все разом.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Annotated, Any

from pydantic import AfterValidator, AwareDatetime, BaseModel, ConfigDict, Field

_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def _check_technique(value: str) -> str:
    if not _TECHNIQUE_RE.match(value):
        raise ValueError(f"не схоже на ATT&CK technique id: {value!r}")
    return value


TechniqueId = Annotated[str, AfterValidator(_check_technique)]


def parent_technique(technique_id: str) -> str:
    """T1558.003 -> T1558; батьківська техніка повертається без змін."""
    return technique_id.split(".", 1)[0]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class GroundTruthStep(_Model):
    """Один крок атаки з еталону: що, де, ким і коли було виконано."""

    step_id: str
    technique_id: TechniqueId
    host: str  # хост, де виконано крок (агент Caldera)
    account: str | None = None  # акаунт, від якого виконано крок
    target_host: str | None = None  # для віддалених технік (PsExec, DCSync) — хост-ціль
    start: AwareDatetime
    end: AwareDatetime
    # False для кроків без слідів у логах (напр. офлайн-крекінг) — не входять у знаменник recall
    observable: bool = True
    source: str = "caldera"
    ability_id: str | None = None


class Event(_Model):
    """Нормалізована подія з Elastic (Windows Security / System / Sysmon)."""

    event_id: str  # _id документа в Elastic або синтетичний id
    timestamp: AwareDatetime
    host: str
    channel: str  # winlog.channel, напр. "Security" або "Microsoft-Windows-Sysmon/Operational"
    code: str  # event.code; рядок, бо номери Sysmon і Security перетинаються
    account: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


class Alert(_Model):
    """Алерт вбудованого правила Elastic (baseline `rules`)."""

    alert_id: str
    timestamp: AwareDatetime
    rule_id: str
    rule_name: str
    rule_version: int | None = None
    severity: str | None = None
    host: str | None = None
    account: str | None = None
    technique_ids: list[TechniqueId] = Field(default_factory=list)
    raw: dict[str, Any] = Field(default_factory=dict)


class Finding(_Model):
    """Висновок аналізатора: заявлена техніка з атрибуцією та доказами."""

    analyzer: str  # rules | single_pass | agent | hybrid
    technique_id: TechniqueId
    timestamp: AwareDatetime
    host: str | None = None
    account: str | None = None
    summary: str = ""
    evidence_event_ids: list[str] = Field(default_factory=list)


class Recommendation(_Model):
    """Рекомендована дія стримування — вихід шару recommender.

    Обирається ЛИШЕ з config/playbook.yaml (фіксований вайтлист). Нічого не
    застосовується на хостах: ефект моделюється контрфактично на еталоні
    (recommender/counterfactual.py). Усі рекомендації проходять підтвердження
    людини (HITL) — requires_confirmation.
    """

    action_id: str  # id дії з playbook
    target: str | None = None  # акаунт/хост/сесія, до якої застосовується дія
    timestamp: AwareDatetime  # час спрацювання (зазвичай час Finding-тригера)
    rationale: str = ""
    requires_confirmation: bool = True  # HITL: без явного підтвердження не «виконується»
    evidence_finding_index: int | None = None  # індекс Finding, що обґрунтував дію
    # Рішення оператора (HITL): True — затверджено, False — відхилено, None — не розглядали.
    # Контрфактика «виконує» дію, лише якщо approved is not False (None=сумісність зі старим).
    approved: bool | None = None
    review_note: str = ""  # хто/як ухвалив (напр. «modeled: no-evidence» або «interactive»)


class RunCost(_Model):
    """Вартість одного повтору (analyze або recommend): час і токени.

    Замінює метрику «затримка рекомендації» (ADR 0015). Лише фактичні дані:
    wall-clock кроку й usage з відповідей провайдера; модель — фактична з відповіді.
    """

    model: str | None = None  # None — LLM не викликався (rules, порожні висновки)
    llm_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    wall_seconds: float


class RunManifest(_Model):
    """Метадані прогону для відтворюваності."""

    run_id: str
    scenario: str  # назва ланцюга з config/chains/ або "benign"
    window_start: AwareDatetime
    window_end: AwareDatetime
    created_at: datetime
    tool_versions: dict[str, str] = Field(default_factory=dict)  # caldera, elastic, rules, ...
    snapshot: str | None = None  # назва снапшоту Ludus перед прогоном
