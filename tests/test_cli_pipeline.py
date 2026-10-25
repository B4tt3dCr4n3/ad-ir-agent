import json

from typer.testing import CliRunner

from adir.cli import app
from adir.collector.snapshot import read_manifest, write_findings
from adir.collector.source import FileSource
from adir.schemas import Finding

runner = CliRunner()


def test_collect_requires_lab_without_synthetic(tmp_path):
    result = runner.invoke(app, ["collect", str(tmp_path / "r")])
    assert result.exit_code == 1


def test_synthetic_collect_then_evaluate(tmp_path):
    run_dir = tmp_path / "run"
    result = runner.invoke(app, ["collect", str(run_dir), "--synthetic", "lsass_psexec"])
    assert result.exit_code == 0, result.output
    assert (
        runner.invoke(app, ["collect", str(run_dir), "--synthetic", "lsass_psexec"]).exit_code == 1
    )

    assert runner.invoke(app, ["evaluate", str(run_dir)]).exit_code == 1  # ще немає findings

    manifest = read_manifest(run_dir)
    alerts = FileSource(run_dir).alerts(manifest.window_start, manifest.window_end)
    findings = [
        Finding(analyzer="rules", technique_id=t, timestamp=a.timestamp, host=a.host)
        for a in alerts
        for t in a.technique_ids
    ]
    write_findings(run_dir, "rules", 0, findings)

    result = runner.invoke(app, ["evaluate", str(run_dir)])
    assert result.exit_code == 0, result.output
    assert "rules" in result.output
    metrics = json.loads((run_dir / "metrics.json").read_text())
    agg = metrics["analyzers"]["rules"]["aggregate"]["metrics"]
    assert agg["detection_rate"]["mean"] == 1.0
    assert metrics["matching_config"]["time_tolerance_minutes"] == 5
