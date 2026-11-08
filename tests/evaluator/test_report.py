from pathlib import Path

from typer.testing import CliRunner

from adir.cli import app
from adir.collector.snapshot import read_manifest, write_findings
from adir.collector.source import FileSource
from adir.evaluator.report import build_report
from adir.schemas import Finding

runner = CliRunner()


def _prep(run_dir: Path, scenario: str) -> None:
    runner.invoke(app, ["collect", str(run_dir), "--synthetic", scenario])
    m = read_manifest(run_dir)
    alerts = FileSource(run_dir).alerts(m.window_start, m.window_end)
    findings = [
        Finding(analyzer="rules", technique_id=t, timestamp=a.timestamp, host=a.host)
        for a in alerts
        for t in a.technique_ids
    ]
    write_findings(run_dir, "rules", 0, findings)
    runner.invoke(app, ["evaluate", str(run_dir)])


def test_report_renders_scenarios(tmp_path):
    covered, gap = tmp_path / "lsass", tmp_path / "kerb"
    _prep(covered, "lsass_psexec")
    _prep(gap, "kerberoasting")
    html = build_report([covered, gap])
    assert "<!doctype html>" in html.lower()
    assert "lsass_psexec" in html and "kerberoasting" in html
    assert "очікувано сильне покриття" in html and "очікувано слабке покриття" in html
    assert "T1021.002" in html  # техніка покритого сценарію
    assert "rules" in html


def test_report_cli_writes_file(tmp_path):
    run_dir = tmp_path / "dc"
    _prep(run_dir, "dcsync")
    out = tmp_path / "r.html"
    res = runner.invoke(app, ["report", str(run_dir), "--output", str(out)])
    assert res.exit_code == 0, res.output
    assert out.exists() and "dcsync" in out.read_text(encoding="utf-8")


def test_report_empty_when_no_metrics(tmp_path):
    html = build_report([tmp_path / "nope"])
    assert "Немає прогонів" in html
