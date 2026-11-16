import json

from typer.testing import CliRunner

from adir.cli import app

runner = CliRunner()


def test_collect_elastic_needs_window_without_manifest(tmp_path):
    # без --synthetic і без вікна/маніфесту — помилка параметрів (не йде в Elastic)
    result = runner.invoke(app, ["collect", str(tmp_path / "r")])
    assert result.exit_code != 0


def test_synthetic_collect_then_evaluate(tmp_path):
    run_dir = tmp_path / "run"
    result = runner.invoke(app, ["collect", str(run_dir), "--synthetic", "lsass_psexec"])
    assert result.exit_code == 0, result.output
    assert (
        runner.invoke(app, ["collect", str(run_dir), "--synthetic", "lsass_psexec"]).exit_code == 1
    )

    assert runner.invoke(app, ["evaluate", str(run_dir)]).exit_code == 1  # ще немає findings

    analyze = ["analyze", str(run_dir), "--analyzer", "rules"]
    result = runner.invoke(app, analyze)
    assert result.exit_code == 0, result.output
    assert (run_dir / "findings" / "rules" / "rep01.json").exists()
    assert not (run_dir / "findings" / "rules" / "rep02.json").exists()  # детермінований
    # повтор: готові висновки пропускаються (відновлюваний захід), не помилка й не перезапис
    rerun = runner.invoke(app, analyze)
    assert rerun.exit_code == 0 and "пропускаю" in rerun.output
    assert not (run_dir / "findings" / "rules" / "rep02.json").exists()

    result = runner.invoke(app, ["evaluate", str(run_dir)])
    assert result.exit_code == 0, result.output
    assert "rules" in result.output
    metrics = json.loads((run_dir / "metrics.json").read_text())
    agg = metrics["analyzers"]["rules"]["aggregate"]["metrics"]
    assert agg["detection_rate"]["mean"] == 1.0
    assert agg["source_host_accuracy"]["mean"] == 0.5
    assert metrics["matching_config"]["time_tolerance_minutes"] == 5


def test_unknown_analyzer(tmp_path):
    run_dir = tmp_path / "run"
    runner.invoke(app, ["collect", str(run_dir), "--synthetic", "benign"])
    assert runner.invoke(app, ["analyze", str(run_dir), "--analyzer", "nope"]).exit_code != 0
