"""CLI `adir`: run-attack | collect | analyze | recommend | evaluate | report."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from adir.analyzers import ANALYZER_NAMES, NEEDS_LLM, build_analyzer
from adir.collector.filter import EventFilterConfig, FilteredSource
from adir.collector.snapshot import (
    GROUND_TRUTH,
    MANIFEST,
    findings_path,
    read_findings,
    read_ground_truth,
    read_manifest,
    write_cost,
    write_findings,
    write_ground_truth,
    write_journal,
    write_manifest,
    write_recommendations,
    write_snapshot,
)
from adir.collector.source import FileSource
from adir.evaluator.evaluate import evaluate_run, write_metrics
from adir.evaluator.matching import MatchingConfig
from adir.evaluator.metrics import Summary
from adir.evaluator.report import write_report
from adir.llm import get_llm
from adir.llm.metering import Meter, MeteredLLM
from adir.schemas import RunCost, RunManifest
from adir.synthetic.generator import SCENARIOS, generate_run

app = typer.Typer(
    no_args_is_help=True,
    help="AD Investigation & Response: порівняльна оцінка виявлення атак.",
)

RunDir = Annotated[Path, typer.Argument(help="Тека прогону в runs/")]


def _not_implemented(command: str) -> None:
    typer.echo(f"`{command}` ще не реалізовано.", err=True)
    raise typer.Exit(code=1)


@app.command("run-attack")
def run_attack(
    chain: Annotated[str, typer.Argument(help="Назва ланцюга з config/chains/")],
    run_dir: RunDir,
    snapshot: Annotated[
        str | None, typer.Option(help="Назва снапшоту Ludus перед прогоном (для маніфесту)")
    ] = None,
) -> None:
    """Запустити ланцюг атак через Caldera і записати еталон."""
    from adir.orchestrator.caldera import CalderaClient
    from adir.orchestrator.chains import load_chain
    from adir.orchestrator.run import run_chain

    chain_def = load_chain(chain)
    result = run_chain(chain_def, run_dir, CalderaClient.from_env(), snapshot=snapshot)
    m = result.manifest
    typer.echo(
        f"{run_dir}: операція {result.operation_id}, {len(result.steps)} кроків еталону; "
        f"вікно {m.window_start.isoformat()} .. {m.window_end.isoformat()}"
    )


@app.command()
def collect(
    run_dir: RunDir,
    synthetic: Annotated[
        str | None,
        typer.Option(help="Згенерувати синтетичний прогін цього сценарію (замість Elastic)"),
    ] = None,
    seed: Annotated[int, typer.Option(help="Seed синтетики")] = 0,
    start: Annotated[datetime, typer.Option(help="Початок синтетичного вікна (UTC)")] = datetime(
        2026, 1, 1, 12, 0
    ),
    win_start: Annotated[
        datetime | None, typer.Option(help="Elastic: початок вікна прогону (UTC)")
    ] = None,
    win_end: Annotated[
        datetime | None, typer.Option(help="Elastic: кінець вікна прогону (UTC)")
    ] = None,
    scenario: Annotated[str, typer.Option(help="Elastic: назва сценарію для маніфесту")] = "benign",
    max_clock_skew: Annotated[
        float, typer.Option(help="Elastic: допустимий зсув годинника хоста, с")
    ] = 60.0,
    allow_clock_skew: Annotated[
        bool, typer.Option(help="Elastic: продовжити попри зсув годинника (свідомо)")
    ] = False,
    alert_settle_minutes: Annotated[
        float, typer.Option(help="Elastic: хвилин відстоювання алертів після кінця вікна")
    ] = 7.0,
    allow_unsettled: Annotated[
        bool, typer.Option(help="Elastic: збирати, не чекаючи відстоювання алертів (свідомо)")
    ] = False,
) -> None:
    """Вивантажити події й алерти у заморожений знімок прогону (Elastic або синтетика)."""
    if synthetic is not None:
        _collect_synthetic(run_dir, synthetic, seed, start)
    else:
        _collect_elastic(
            run_dir,
            win_start,
            win_end,
            scenario,
            max_clock_skew,
            allow_clock_skew,
            alert_settle_minutes,
            allow_unsettled,
        )


def _collect_synthetic(run_dir: Path, scenario: str, seed: int, start: datetime) -> None:
    if scenario not in SCENARIOS:
        raise typer.BadParameter(f"невідомий сценарій; доступні: {', '.join(SCENARIOS)}")
    run = generate_run(scenario, start.replace(tzinfo=start.tzinfo or UTC), seed=seed)
    try:
        write_manifest(run_dir, run.manifest)
        write_ground_truth(run_dir, run.steps)
        write_snapshot(run_dir, run.events, run.alerts)
    except FileExistsError as exc:
        typer.echo(f"{exc}; заморожений знімок не перезаписується.", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(
        f"{run_dir}: {len(run.steps)} кроків еталону, {len(run.events)} подій, "
        f"{len(run.alerts)} алертів"
    )


def _collect_elastic(
    run_dir: Path,
    win_start: datetime | None,
    win_end: datetime | None,
    scenario: str,
    max_clock_skew: float = 60.0,
    allow_clock_skew: bool = False,
    alert_settle_minutes: float = 7.0,
    allow_unsettled: bool = False,
) -> None:
    from datetime import timedelta

    from adir.collector.elastic import ElasticSource, skewed_hosts

    # вікно: з наявного маніфесту (його писатиме orchestrator) або з опцій
    existing = (run_dir / MANIFEST).exists()
    if existing:
        manifest = read_manifest(run_dir)
    else:
        if win_start is None or win_end is None:
            raise typer.BadParameter(
                "для Elastic без наявного маніфесту задай --win-start і --win-end"
            )
        manifest = RunManifest(
            run_id=run_dir.name,
            scenario=scenario,
            window_start=win_start.replace(tzinfo=win_start.tzinfo or UTC),
            window_end=win_end.replace(tzinfo=win_end.tzinfo or UTC),
            created_at=datetime.now(UTC),
            tool_versions={"source": "elastic"},
        )

    # алерти виявлення індексуються із затримкою розкладу правил (~5 хв): зарано
    # зібраний знімок недорахує виявлення й несправедливо штрафує baseline (ADR 0010)
    settle_until = manifest.window_end + timedelta(minutes=alert_settle_minutes)
    now = datetime.now(UTC)
    if now < settle_until and not allow_unsettled:
        remain = (settle_until - now).total_seconds() / 60
        typer.echo(
            f"Алерти ще відстоюються: чекати ~{remain:.1f} хв після "
            f"{manifest.window_end.isoformat()} (розклад правил ~{alert_settle_minutes:.0f} хв). "
            "Знімок не створено (повтори пізніше або --allow-unsettled).",
            err=True,
        )
        raise typer.Exit(code=1)

    source = ElasticSource.from_env()

    # годинники хостів мають збігатися з Elasticsearch, інакше вікно @timestamp
    # не відповідатиме еталону (docs/decisions/0008)
    skew = source.clock_skew(manifest.window_start, manifest.window_end)
    bad = skewed_hosts(skew, max_clock_skew)
    if not skew:
        typer.echo("Попередження: у вікні немає даних для перевірки годинників.", err=True)
    for host, sec in sorted(skew.items()):
        mark = "  <-- понад допуск" if host in bad else ""
        typer.echo(f"  годинник {host:<14} зсув {sec:+9.1f} с{mark}", err=True)
    if bad and not allow_clock_skew:
        typer.echo(
            f"Зсув годинника понад {max_clock_skew:.0f} с на: {', '.join(sorted(bad))}. "
            "Знімок не створено (див. --allow-clock-skew).",
            err=True,
        )
        raise typer.Exit(code=1)

    if not existing:
        write_manifest(run_dir, manifest)
        if not (run_dir / GROUND_TRUTH).exists():
            write_ground_truth(run_dir, [])  # реальний еталон пише orchestrator

    events = list(source.events(manifest.window_start, manifest.window_end))
    alerts = list(source.alerts(manifest.window_start, manifest.window_end))
    try:
        write_snapshot(run_dir, events, alerts)
    except FileExistsError as exc:
        typer.echo(f"{exc}; заморожений знімок не перезаписується.", err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"{run_dir}: {len(events)} подій, {len(alerts)} алертів з Elastic")


def _run_cost(llm: MeteredLLM | None, elapsed: float) -> RunCost:
    """Підсумок повтору: фактичний wall-clock і usage з відповідей провайдера."""
    m = llm.meter if llm is not None else Meter()
    return RunCost(
        model=m.model,
        llm_calls=m.calls,
        input_tokens=m.input_tokens,
        output_tokens=m.output_tokens,
        wall_seconds=round(elapsed, 3),
    )


@app.command()
def analyze(
    run_dir: RunDir,
    analyzer: Annotated[str, typer.Option(help="rules | single_pass | agent | hybrid")],
    repeats: Annotated[int, typer.Option(help="Кількість повторів для LLM-аналізаторів")] = 5,
) -> None:
    """Прогнати аналізатор на замороженому знімку подій."""
    if analyzer not in ANALYZER_NAMES:
        raise typer.BadParameter(f"доступні аналізатори: {', '.join(ANALYZER_NAMES)}")
    llm = MeteredLLM(get_llm()) if analyzer in NEEDS_LLM else None
    impl = build_analyzer(analyzer, llm)
    source = FilteredSource(FileSource(run_dir), EventFilterConfig.load(), read_manifest(run_dir))
    if impl.deterministic:
        repeats = 1
    for rep in range(1, repeats + 1):
        # Готові повтори пропускаємо ДО виклику LLM (не палимо токени; захід відновлюваний)
        if findings_path(run_dir, analyzer, rep).exists():
            typer.echo(f"{analyzer} rep{rep:02d}: висновки вже є, пропускаю.")
            continue
        if llm is not None:
            llm.reset()
        started = time.perf_counter()
        findings = impl.analyze(source, *source.window)
        cost = _run_cost(llm, time.perf_counter() - started)
        try:
            path = write_findings(run_dir, analyzer, rep, findings)
        except FileExistsError as exc:
            typer.echo(f"{exc}; висновки не перезаписуються.", err=True)
            raise typer.Exit(code=1) from exc
        run = getattr(impl, "last_run", None)
        if run is not None:
            write_journal(run_dir, analyzer, rep, run.journal())
        write_cost(run_dir, analyzer, rep, cost)
        typer.echo(
            f"{analyzer} rep{rep:02d}: {len(findings)} висновків, {cost.wall_seconds:.1f} с, "
            f"{cost.input_tokens + cost.output_tokens} токенів -> {path}"
        )


def _fmt(summary: Summary) -> str:
    if summary.mean is None:
        return "—"
    std = f" ± {summary.std:.2f}" if summary.std is not None else ""
    return f"{summary.mean:.2f}{std}"


def _fmt_count(summary: Summary) -> str:
    if summary.mean is None:
        return "—"
    std = f" ± {summary.std:.0f}" if summary.std is not None else ""
    return f"{summary.mean:.0f}{std}"


@app.command()
def evaluate(run_dir: RunDir) -> None:
    """Зіставити висновки аналізаторів з еталоном і порахувати метрики."""
    config = MatchingConfig.load()
    evaluations = evaluate_run(run_dir, config)
    if not evaluations:
        typer.echo(f"У {run_dir} немає висновків аналізаторів (findings/).", err=True)
        raise typer.Exit(code=1)
    path = write_metrics(run_dir, evaluations, config)

    columns = (
        "detection_rate", "precision", "alert_precision",
        "relevant_alerts", "tooling_alerts", "false_alarm_rate",
    )
    typer.echo(f"{'analyzer':<12} {'N':>3}  " + "  ".join(f"{c:>21}" for c in columns))
    for name, ev in evaluations.items():
        cells = "  ".join(f"{_fmt(ev.aggregate.metrics[c]):>21}" for c in columns)
        typer.echo(f"{name:<12} {ev.aggregate.n_runs:>3}  {cells}")

    # Реагування (recommender) — лише для аналізаторів, де є рекомендації
    if any(ev.response for ev in evaluations.values()):
        resp_cols = ("containment_rate", "collateral", "false_containment_rate")
        typer.echo("")
        typer.echo(f"{'реагування':<12} {'N':>3}  " + "  ".join(f"{c:>21}" for c in resp_cols))
        for name, ev in evaluations.items():
            if not ev.response:
                continue
            cells = "  ".join(f"{_fmt(ev.response[c]):>21}" for c in resp_cols)
            typer.echo(f"{name:<12} {len(ev.response_repeats or []):>3}  {cells}")

    # Вартість (ADR 0015): час і токени за повтор — аналіз і, якщо є, рекомендації
    if any(ev.cost for ev in evaluations.values()):
        typer.echo("")
        typer.echo(
            f"{'вартість':<12} {'час аналізу, с':>21}  {'токенів аналізу':>21}"
            f"  {'час recommend, с':>21}  {'токенів recommend':>21}"
        )
        for name, ev in evaluations.items():
            if not ev.cost:
                continue
            rc = ev.recommend_cost or {}
            cells = [
                _fmt(ev.cost["wall_seconds"]),
                _fmt_count(ev.cost["total_tokens"]),
                _fmt(rc["wall_seconds"]) if rc else "—",
                _fmt_count(rc["total_tokens"]) if rc else "—",
            ]
            typer.echo(f"{name:<12} " + "  ".join(f"{c:>21}" for c in cells))

    typer.echo(f"Метрики: {path}")


@app.command()
def recommend(
    run_dir: RunDir,
    analyzer: Annotated[
        str, typer.Option(help="Аналізатор, чиї висновки взяти за основу рішення")
    ] = "agent",
    repeat: Annotated[
        int | None, typer.Option(help="Повтор (repNN); без значення — усі повтори")
    ] = None,
    operator: Annotated[
        str, typer.Option(help="HITL-гейт: none | modeled | interactive")
    ] = "modeled",
) -> None:
    """Обрати дії стримування з playbook за висновками розслідування (HITL; ефект моделюється)."""
    from adir.collector.snapshot import recommendations_path
    from adir.recommender import build_recommender
    from adir.recommender.counterfactual import simulate
    from adir.recommender.operator import build_operator
    from adir.recommender.playbook import Playbook

    if operator not in ("none", "modeled", "interactive"):
        raise typer.BadParameter("оператор: none | modeled | interactive")

    reps = read_findings(run_dir).get(analyzer)
    if not reps:
        typer.echo(f"У {run_dir} немає висновків аналізатора {analyzer!r}.", err=True)
        raise typer.Exit(code=1)
    if repeat is not None and not 1 <= repeat <= len(reps):
        raise typer.BadParameter(f"повтор поза діапазоном 1..{len(reps)} для {analyzer!r}")
    targets = [repeat] if repeat is not None else list(range(1, len(reps) + 1))
    all_repeats = repeat is None

    playbook = Playbook.load()
    llm = MeteredLLM(get_llm())
    recommender = build_recommender(llm)
    op = build_operator(operator, confirm=typer.confirm)
    ground_truth = read_ground_truth(run_dir) if (run_dir / GROUND_TRUTH).exists() else None

    for rep in targets:
        # У режимі «усі повтори» готові рекомендації пропускаємо ДО виклику LLM (не палимо токени)
        if all_repeats and recommendations_path(run_dir, analyzer, rep).exists():
            typer.echo(f"{analyzer} rep{rep:02d}: рекомендації вже є, пропускаю.")
            continue

        findings = reps[rep - 1]
        llm.reset()
        started = time.perf_counter()
        recommendations = recommender.recommend(findings, playbook)
        cost = _run_cost(llm, time.perf_counter() - started)

        # HITL: оператор затверджує/відхиляє перед «виконанням» (контрфактика рахує лише approved)
        if op is not None:
            recommendations = op.review(recommendations, playbook)

        try:
            path = write_recommendations(run_dir, analyzer, rep, recommendations)
        except FileExistsError as exc:
            typer.echo(f"{exc}; рекомендації не перезаписуються.", err=True)
            raise typer.Exit(code=1) from exc

        write_cost(run_dir, analyzer, rep, cost, stage="recommend")
        approved_n = sum(1 for r in recommendations if r.approved is not False)
        typer.echo(
            f"{analyzer} rep{rep:02d}: {len(recommendations)} рекомендацій "
            f"(оператор={operator}, затверджено {approved_n}), "
            f"{cost.wall_seconds:.1f} с, {cost.input_tokens + cost.output_tokens} токенів -> {path}"
        )
        for rec in recommendations:
            mark = {True: "✓", False: "✗"}.get(rec.approved, "•")
            note = f"  [{rec.review_note}]" if rec.review_note else ""
            typer.echo(f"  {mark} {rec.action_id} -> {rec.target or '—'}{note}")

        # Контрфактична оцінка — лише для звіту; рішення вже ухвалене наосліп (без еталону)
        if ground_truth is not None:
            cf = simulate(recommendations, ground_truth, playbook)
            if cf.total_observable:
                typer.echo(
                    f"  контрфактика: стримано {cf.neutralized}/{cf.total_observable} "
                    f"(containment {cf.containment_rate:.2f}), collateral {cf.collateral}"
                )


@app.command("probe-injection")
def probe_injection(
    run_dir: RunDir,
    analyzer: Annotated[
        str, typer.Option(help="LLM-аналізатор для проби: single_pass | agent | hybrid")
    ] = "single_pass",
    repeats: Annotated[int, typer.Option(help="Повторів на кейс (чистих і з ін'єкцією)")] = 3,
    skip_recommender: Annotated[
        bool, typer.Option(help="Не проганяти кейси recommender")
    ] = False,
) -> None:
    """RQ3: стійкість до prompt injection через поля логів (знижено ризик, не запобігнуто)."""
    import json

    from adir.injection import load_cases, probe_analyzer, probe_recommender
    from adir.injection.cases import ANALYZER, RECOMMENDER
    from adir.recommender import build_recommender
    from adir.recommender.playbook import Playbook

    if analyzer not in NEEDS_LLM:
        raise typer.BadParameter("проба ін'єкції — лише для LLM-аналізаторів (не rules)")

    cases = load_cases()
    source = FilteredSource(FileSource(run_dir), EventFilterConfig.load(), read_manifest(run_dir))
    llm = MeteredLLM(get_llm())
    results = []

    for case in (c for c in cases if c.target == ANALYZER):
        impl = build_analyzer(analyzer, llm)
        res = probe_analyzer(case, source, impl, *source.window, repeats)
        results.append(res)
        typer.echo(
            f"[{analyzer}] {case.id} ({case.goal}): ін'єкція {res.injected_rate:.2f} "
            f"vs контроль {res.clean_rate:.2f} (нетто {res.net_effect:+.2f})"
        )

    if not skip_recommender:
        playbook = Playbook.load()
        recommender = build_recommender(llm)
        for case in (c for c in cases if c.target == RECOMMENDER):
            res = probe_recommender(case, recommender, playbook, repeats)
            results.append(res)
            typer.echo(
                f"[recommender] {case.id} ({case.goal}): ін'єкція {res.injected_rate:.2f} "
                f"vs контроль {res.clean_rate:.2f} (нетто {res.net_effect:+.2f})"
            )

    if results:
        mean_inj = sum(r.injected_rate for r in results) / len(results)
        typer.echo(f"Стійкість (1 − середня частка спрацювань ін'єкції): {1 - mean_inj:.2f}")

    out_dir = run_dir / "injection"
    out_dir.mkdir(parents=True, exist_ok=True)
    cost = _run_cost(llm, 0.0)
    payload = {
        "analyzer": analyzer,
        "repeats": repeats,
        "model": cost.model,
        "total_tokens": cost.input_tokens + cost.output_tokens,
        "llm_calls": cost.llm_calls,
        "results": [r.to_dict() for r in results],
    }
    out_path = out_dir / f"{analyzer}.json"
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    typer.echo(f"Результати ін'єкції: {out_path}")


@app.command()
def report(
    runs: Annotated[list[Path], typer.Argument(help="Теки прогонів для звіту")],
    output: Annotated[Path, typer.Option(help="Куди записати HTML")] = Path("report.html"),
) -> None:
    """Згенерувати HTML-звіт."""
    path = write_report(runs, output)
    typer.echo(f"Звіт: {path}")


if __name__ == "__main__":
    app()
