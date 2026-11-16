"""Метрики виявлення та агрегація N повторів (середнє ± std).

Метрики одного прогону рахуються з MatchResult. Неспостережувані кроки
(observable=False) не входять у recall і атрибуцію, але Finding, що їм
відповідає, не вважається «вигаданим».
"""

from __future__ import annotations

import statistics
from collections import defaultdict
from dataclasses import dataclass, fields

from adir.evaluator.matching import MatchLevel, MatchResult
from adir.schemas import RunCost


@dataclass(frozen=True)
class RunMetrics:
    detection_rate: float | None  # Σ score / кількість спостережуваних кроків
    strict_detection_rate: float | None  # лише повні збіги техніки
    host_accuracy: float | None  # серед виявлених кроків (джерело або ціль — за конфігом)
    source_host_accuracy: float | None  # сувора: лише хост-джерело
    account_accuracy: float | None  # серед виявлених кроків з відомим акаунтом
    precision: float | None  # частка не «вигаданих» Finding; None — Finding немає
    false_positives: int  # кількість «вигаданих» Finding (на benign-вікні — усі Finding)
    n_findings: int
    # Alert-level (ADR 0023): rules роздуває 1 алерт у N висновків (по техніці threat-mapping);
    # тут висновки згортаються назад до алерту (evidence_event_ids). alert_precision — частка
    # алертів, чия threat-mapping містить еталонну техніку; tooling_alerts — решта (генеричний
    # offensive-tooling-шум доставки, не сигнатура техніки). Для LLM alert=finding (без роздуття).
    alert_precision: float | None
    n_alerts: int  # унікальних алертів/висновків-джерел
    relevant_alerts: int  # алерти, релевантні техніці (є збіг з еталоном)
    tooling_alerts: int  # алерти без збігу з еталоном (tooling/шум)
    per_technique: dict[str, float]  # technique_id -> середній score кроків цієї техніки


def _ratio(num: float, den: int) -> float | None:
    return num / den if den else None


def compute_run_metrics(result: MatchResult) -> RunMetrics:
    observable = [s for s in result.steps if s.step.observable]
    detected = [s for s in observable if s.level is not None]
    account_scored = [s for s in detected if s.account_correct is not None]

    by_technique: dict[str, list[float]] = defaultdict(list)
    for s in observable:
        by_technique[s.step.technique_id].append(s.score)

    n_findings = len(result.findings)
    false_positives = sum(f.hallucinated for f in result.findings)

    # Alert-level: згорнути висновки до алерту-джерела (evidence_event_ids[0]); у кого його
    # немає (LLM) — кожен висновок сам собі «алерт». Алерт релевантний, якщо бодай один його
    # висновок не «вигаданий» (threat-mapping містить еталонну техніку).
    alert_groups: dict[str, list[bool]] = defaultdict(list)
    for i, f in enumerate(result.findings):
        key = f.finding.evidence_event_ids[0] if f.finding.evidence_event_ids else f"_f{i}"
        alert_groups[key].append(not f.hallucinated)
    n_alerts = len(alert_groups)
    relevant_alerts = sum(1 for hits in alert_groups.values() if any(hits))
    tooling_alerts = n_alerts - relevant_alerts

    return RunMetrics(
        detection_rate=_ratio(sum(s.score for s in observable), len(observable)),
        strict_detection_rate=_ratio(
            sum(s.level is MatchLevel.FULL for s in observable), len(observable)
        ),
        host_accuracy=_ratio(sum(bool(s.host_correct) for s in detected), len(detected)),
        source_host_accuracy=_ratio(
            sum(bool(s.source_host_correct) for s in detected), len(detected)
        ),
        account_accuracy=_ratio(
            sum(bool(s.account_correct) for s in account_scored), len(account_scored)
        ),
        precision=_ratio(n_findings - false_positives, n_findings),
        false_positives=false_positives,
        n_findings=n_findings,
        alert_precision=_ratio(relevant_alerts, n_alerts),
        n_alerts=n_alerts,
        relevant_alerts=relevant_alerts,
        tooling_alerts=tooling_alerts,
        per_technique={t: statistics.fmean(v) for t, v in sorted(by_technique.items())},
    )


@dataclass(frozen=True)
class Summary:
    mean: float | None
    std: float | None  # вибіркове std; None, якщо значень менше двох
    n: int  # кількість прогонів, де метрика визначена


def summarize(values: list[float | None]) -> Summary:
    present = [v for v in values if v is not None]
    if not present:
        return Summary(None, None, 0)
    std = statistics.stdev(present) if len(present) > 1 else None
    return Summary(statistics.fmean(present), std, len(present))


@dataclass(frozen=True)
class ResponseMetrics:
    """Метрики шару реагування (recommender) одного повтору — з контрфактики.

    Рахуються, лише коли для повтору є рекомендації; інакше None на рівні прогону.
    """

    containment_rate: float | None  # нейтралізовано / усіх спостережних кроків еталону
    collateral: int  # дії, що не влучили в жоден крок атаки (вартість хибної рекомендації)
    n_recommendations: int


def aggregate_response(runs: list[ResponseMetrics]) -> dict[str, Summary]:
    """Середнє ± std полів ResponseMetrics за N повторами + частка хибного стримування.

    `false_containment_rate` — частка повторів із collateral>0 (дія, що не влучила в
    жоден крок атаки). На benign-вікні це FPR реагування: будь-яка рекомендована дія
    стримування — хибна. У [0,1].
    """
    names = [f.name for f in fields(ResponseMetrics)]
    result = {name: summarize([getattr(r, name) for r in runs]) for name in names}
    result["false_containment_rate"] = summarize(
        [1.0 if r.collateral > 0 else 0.0 for r in runs]
    )
    return result


# Поля вартості повтору для агрегації (total_tokens — похідне: вхід + вихід)
COST_FIELDS = ("wall_seconds", "total_tokens", "input_tokens", "output_tokens", "llm_calls")


def aggregate_cost(runs: list[RunCost]) -> dict[str, Summary]:
    """Середнє ± std часу й токенів за N повторами (ADR 0015)."""

    def value(run: RunCost, name: str) -> float:
        if name == "total_tokens":
            return run.input_tokens + run.output_tokens
        return getattr(run, name)

    return {name: summarize([value(r, name) for r in runs]) for name in COST_FIELDS}


@dataclass(frozen=True)
class AggregateMetrics:
    n_runs: int
    metrics: dict[str, Summary]  # назва поля RunMetrics -> Summary
    per_technique: dict[str, Summary]


def aggregate(runs: list[RunMetrics]) -> AggregateMetrics:
    """Агрегувати N повторів одного сценарію й аналізатора."""
    scalar = [f.name for f in fields(RunMetrics) if f.name != "per_technique"]
    techniques = sorted({t for r in runs for t in r.per_technique})
    metrics = {name: summarize([getattr(r, name) for r in runs]) for name in scalar}
    # FPR виявлення: частка повторів із бодай одним «вигаданим» Finding. На benign-вікні
    # (еталон порожній) усі Finding — хибні, тож це частота хибної тривоги. У [0,1].
    metrics["false_alarm_rate"] = summarize(
        [1.0 if r.false_positives > 0 else 0.0 for r in runs]
    )
    return AggregateMetrics(
        n_runs=len(runs),
        metrics=metrics,
        per_technique={t: summarize([r.per_technique.get(t) for r in runs]) for t in techniques},
    )
