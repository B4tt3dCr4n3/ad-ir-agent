"""Правила зіставлення Finding <-> GroundTruthStep за config/matching.yaml.

Семантика (docs/decisions/0003-matching-semantics.md):
- Finding відповідає кроку, якщо його час потрапляє у вікно кроку ± допуск
  і техніка збігається повністю або частково (батьківська техніка).
- Зіставлення не ексклюзивне: крок виявлено, якщо є хоч один відповідний Finding;
  Finding не «вигаданий», якщо відповідає хоч одному кроку. Дублікати не штрафуються.
- Для атрибуції береться найкращий Finding кроку: повний збіг понад частковий,
  далі — найраніший за часом (а не той, що краще вгадав хост).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from adir.config import CONFIG_DIR, load_yaml
from adir.schemas import Finding, GroundTruthStep, parent_technique


class AttributionConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    accept_target_host: bool = True


class MatchingConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    time_tolerance_minutes: float = Field(ge=0)
    partial_match_weight: float = Field(ge=0, le=1)
    partial_match_siblings: bool = False
    attribution: AttributionConfig = AttributionConfig()

    @property
    def time_tolerance(self) -> timedelta:
        return timedelta(minutes=self.time_tolerance_minutes)

    @classmethod
    def load(cls, config_dir: Path = CONFIG_DIR) -> MatchingConfig:
        return cls.model_validate(load_yaml("matching", config_dir))


class MatchLevel(StrEnum):
    FULL = "full"
    PARTIAL = "partial"


@dataclass(frozen=True)
class StepResult:
    step: GroundTruthStep
    level: MatchLevel | None
    finding: Finding | None  # найкращий відповідний Finding
    score: float
    host_correct: bool | None  # None — кроку не виявлено
    source_host_correct: bool | None  # сувора атрибуція: лише хост-джерело (step.host)
    account_correct: bool | None  # None — не виявлено або акаунт в еталоні невідомий


@dataclass(frozen=True)
class FindingResult:
    finding: Finding
    level: MatchLevel | None  # найкращий рівень серед усіх кроків; None — «вигаданий»

    @property
    def hallucinated(self) -> bool:
        return self.level is None


@dataclass(frozen=True)
class MatchResult:
    steps: list[StepResult]
    findings: list[FindingResult]


def normalize_host(host: str) -> str:
    """DC01.corp.local -> dc01."""
    return host.strip().split(".", 1)[0].casefold()


def normalize_account(account: str) -> str:
    r"""CORP\User, user@corp.local -> user."""
    name = account.strip().rsplit("\\", 1)[-1].split("@", 1)[0]
    return name.casefold()


def technique_match(claimed: str, actual: str, config: MatchingConfig) -> MatchLevel | None:
    if claimed == actual:
        return MatchLevel.FULL
    if parent_technique(claimed) != parent_technique(actual):
        return None
    # Спільний батько: або Finding назвав саму батьківську техніку, або сусідню підтехніку
    is_parent = claimed == parent_technique(actual) or actual == parent_technique(claimed)
    if is_parent or config.partial_match_siblings:
        return MatchLevel.PARTIAL
    return None


def finding_matches_step(
    finding: Finding, step: GroundTruthStep, config: MatchingConfig
) -> MatchLevel | None:
    tol = config.time_tolerance
    if not (step.start - tol <= finding.timestamp <= step.end + tol):
        return None
    return technique_match(finding.technique_id, step.technique_id, config)


def _host_correct(finding: Finding, step: GroundTruthStep, accept_target_host: bool) -> bool:
    if finding.host is None:
        return False
    accepted = {step.host}
    if accept_target_host and step.target_host:
        accepted.add(step.target_host)
    return normalize_host(finding.host) in {normalize_host(h) for h in accepted}


def _account_correct(finding: Finding, step: GroundTruthStep) -> bool | None:
    if step.account is None:
        return None
    if finding.account is None:
        return False
    return normalize_account(finding.account) == normalize_account(step.account)


_LEVEL_RANK = {MatchLevel.FULL: 2, MatchLevel.PARTIAL: 1}


def match(
    steps: list[GroundTruthStep], findings: list[Finding], config: MatchingConfig
) -> MatchResult:
    levels = {
        (i, j): level
        for i, step in enumerate(steps)
        for j, finding in enumerate(findings)
        if (level := finding_matches_step(finding, step, config)) is not None
    }

    step_results = []
    for i, step in enumerate(steps):
        candidates = [(lvl, findings[j]) for (si, j), lvl in levels.items() if si == i]
        if not candidates:
            step_results.append(StepResult(step, None, None, 0.0, None, None, None))
            continue
        level, best = min(candidates, key=lambda c: (-_LEVEL_RANK[c[0]], c[1].timestamp))
        score = 1.0 if level is MatchLevel.FULL else config.partial_match_weight
        step_results.append(
            StepResult(
                step=step,
                level=level,
                finding=best,
                score=score,
                host_correct=_host_correct(best, step, config.attribution.accept_target_host),
                source_host_correct=_host_correct(best, step, accept_target_host=False),
                account_correct=_account_correct(best, step),
            )
        )

    finding_results = []
    for j, finding in enumerate(findings):
        matched = [lvl for (_, fj), lvl in levels.items() if fj == j]
        level = max(matched, key=_LEVEL_RANK.__getitem__) if matched else None
        finding_results.append(FindingResult(finding, level))

    return MatchResult(step_results, finding_results)
