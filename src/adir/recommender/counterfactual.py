"""Контрфактична оцінка рекомендацій: що МОДЕЛЬ дії змінила б на еталоні.

Нічого не застосовується на хостах. Для кожної підтвердженої (HITL) рекомендації
моделюємо, які кроки атаки вона б НЕЙТРАЛІЗУВАЛА: кроки еталону, що починаються
ПІСЛЯ часу спрацювання і чия ціль (акаунт/хост) збігається з ціллю дії. Стримування
обмежує подальшу шкоду, а не скасовує вже виконаний крок.

Еталон тут — ЛИШЕ для оцінки; засліплення зберігається (рекомендувач його не бачив).

Модель навмисне проста (скелет тижня 4): дія або повністю припиняє подальшу
активність цілі, або ні. Градації (часткові ефекти, вартість необоротних дій,
затримка застосування) лишаємо на розширення.
"""

from __future__ import annotations

from dataclasses import dataclass

from adir.evaluator.matching import normalize_account, normalize_host
from adir.recommender.playbook import Playbook, PlaybookAction
from adir.schemas import GroundTruthStep, Recommendation


@dataclass(frozen=True)
class CounterfactualResult:
    recommendations: int  # скільки рекомендацій розглянуто
    total_observable: int  # спостережних кроків атаки в еталоні
    neutralized: int  # скільки з них дії б зупинили
    containment_rate: float  # neutralized / total_observable
    collateral: int  # дії, що не влучили в жоден крок (вартість хибної рекомендації)


def _target_matches(action: PlaybookAction, rec: Recommendation, step: GroundTruthStep) -> bool:
    if rec.target is None or action.target_scope == "none":
        return False
    if action.target_scope in ("account", "session"):
        if step.account is None:
            return False
        return normalize_account(step.account) == normalize_account(rec.target)
    if action.target_scope == "host":
        hosts = {step.host} | ({step.target_host} if step.target_host else set())
        return normalize_host(rec.target) in {normalize_host(h) for h in hosts}
    return False


def simulate(
    recommendations: list[Recommendation],
    ground_truth: list[GroundTruthStep],
    playbook: Playbook,
) -> CounterfactualResult:
    observable = [s for s in ground_truth if s.observable]
    neutralized_ids: set[str] = set()
    collateral = 0
    for rec in recommendations:
        if rec.approved is False:
            continue  # HITL: оператор відхилив дію -> не «виконується»
        action = playbook.get(rec.action_id)
        if action is None or action.target_scope == "none":
            continue  # no_action / невідома дія нічого не стримує
        hit = {
            s.step_id
            for s in observable
            if s.start > rec.timestamp and _target_matches(action, rec, s)
        }
        if hit:
            neutralized_ids |= hit
        else:
            collateral += 1  # дію вжито, але жодного кроку атаки вона б не зупинила
    total = len(observable)
    return CounterfactualResult(
        recommendations=len(recommendations),
        total_observable=total,
        neutralized=len(neutralized_ids),
        containment_rate=len(neutralized_ids) / total if total else 0.0,
        collateral=collateral,
    )
