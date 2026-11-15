"""Вартість прогону (ADR 0015): запис часу й токенів CLI, агрегація, звіт."""

import json

from typer.testing import CliRunner

from adir.analyzers.llm_output import FindingsOutput, RawFinding
from adir.cli import app
from adir.collector.snapshot import read_costs
from adir.evaluator.report import build_report
from adir.llm.fake import FakeLLM
from adir.recommender.llm_recommender import RawRecommendation, RecommendationsOutput

runner = CliRunner()


def _collect(run_dir):
    result = runner.invoke(app, ["collect", str(run_dir), "--synthetic", "kerberoasting"])
    assert result.exit_code == 0, result.output


def test_rules_cost_has_time_but_no_llm(tmp_path):
    run_dir = tmp_path / "run"
    _collect(run_dir)
    assert runner.invoke(app, ["analyze", str(run_dir), "--analyzer", "rules"]).exit_code == 0
    [cost] = read_costs(run_dir)["rules"]
    assert cost.llm_calls == 0 and cost.model is None
    assert cost.input_tokens == cost.output_tokens == 0
    assert cost.wall_seconds >= 0


def test_llm_cost_per_repeat_then_evaluate_and_report(tmp_path, monkeypatch):
    run_dir = tmp_path / "run"
    _collect(run_dir)
    finding = RawFinding(technique_id="T1558.003", timestamp="2026-01-01T12:00:00+00:00")
    monkeypatch.setattr(
        "adir.cli.get_llm", lambda: FakeLLM(responder=lambda d: FindingsOutput(findings=[finding]))
    )
    args = ["analyze", str(run_dir), "--analyzer", "single_pass", "--repeats", "2"]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output

    costs = read_costs(run_dir)["single_pass"]
    # лічильник скидається між повторами: кожен повтор — один виклик, а не накопичення
    assert [(c.llm_calls, c.input_tokens, c.output_tokens) for c in costs] == [(1, 100, 50)] * 2
    assert costs[0].model == "fake-model"

    rec = RecommendationsOutput(recommendations=[RawRecommendation(action_id="no_action")])
    monkeypatch.setattr("adir.cli.get_llm", lambda: FakeLLM(responder=lambda d: rec))
    args = ["recommend", str(run_dir), "--analyzer", "single_pass", "--repeat", "1"]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    [rcost] = read_costs(run_dir, "recommend")["single_pass"]
    assert rcost.llm_calls == 1

    result = runner.invoke(app, ["evaluate", str(run_dir)])
    assert result.exit_code == 0, result.output
    assert "вартість" in result.output
    sp = json.loads((run_dir / "metrics.json").read_text())["analyzers"]["single_pass"]
    assert sp["cost"]["total_tokens"]["mean"] == 150
    assert sp["cost"]["llm_calls"]["n"] == 2
    assert sp["recommend_cost"]["total_tokens"]["mean"] == 150

    html = build_report([run_dir])
    assert "Вартість (час і токени)" in html and "Токенів аналізу за прогін" in html


def test_runs_without_cost_files_still_evaluate(tmp_path):
    # пілотні прогони тижнів 3–4 зроблено до обліку вартості
    run_dir = tmp_path / "run"
    _collect(run_dir)
    runner.invoke(app, ["analyze", str(run_dir), "--analyzer", "rules"])
    (run_dir / "findings" / "rules" / "rep01.cost.json").unlink()
    result = runner.invoke(app, ["evaluate", str(run_dir)])
    assert result.exit_code == 0, result.output
    rules = json.loads((run_dir / "metrics.json").read_text())["analyzers"]["rules"]
    assert rules["cost"] is None
    assert "Вартість (час і токени)" not in build_report([run_dir])
