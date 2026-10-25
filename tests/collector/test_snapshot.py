from datetime import UTC, datetime

import pytest

from adir.collector.snapshot import (
    read_findings,
    read_ground_truth,
    read_manifest,
    write_findings,
    write_ground_truth,
    write_manifest,
    write_snapshot,
)
from adir.collector.source import FileSource
from adir.schemas import Finding
from adir.synthetic.generator import generate_run

T0 = datetime(2026, 10, 25, 12, 0, tzinfo=UTC)


@pytest.fixture
def run(tmp_path):
    run = generate_run("lsass_psexec", T0)
    write_manifest(tmp_path, run.manifest)
    write_ground_truth(tmp_path, run.steps)
    write_snapshot(tmp_path, run.events, run.alerts)
    return run


def test_roundtrip(tmp_path, run):
    assert read_manifest(tmp_path) == run.manifest
    assert read_ground_truth(tmp_path) == run.steps
    source = FileSource(tmp_path)
    window = (run.manifest.window_start, run.manifest.window_end)
    assert list(source.events(*window)) == run.events
    assert list(source.alerts(*window)) == run.alerts


def test_snapshot_is_frozen(tmp_path, run):
    with pytest.raises(FileExistsError):
        write_snapshot(tmp_path, run.events, run.alerts)
    with pytest.raises(FileExistsError):
        write_manifest(tmp_path, run.manifest)


def test_file_source_interval_inclusive(tmp_path, run):
    first, last = run.events[0], run.events[-1]
    got = list(FileSource(tmp_path).events(first.timestamp, last.timestamp))
    assert got[0] == first and got[-1] == last
    assert list(FileSource(tmp_path).events(T0.replace(year=2020), T0.replace(year=2021))) == []


def test_findings_by_analyzer_and_repeat(tmp_path):
    f = Finding(analyzer="agent", technique_id="T1003.001", timestamp=T0)
    for rep in (10, 2, 1):  # порядок номерів, а не лексикографічний
        write_findings(tmp_path, "agent", rep, [f] * rep)
    write_findings(tmp_path, "rules", 0, [])
    found = read_findings(tmp_path)
    assert sorted(found) == ["agent", "rules"]
    assert [len(r) for r in found["agent"]] == [1, 2, 10]
    assert found["rules"] == [[]]
    with pytest.raises(FileExistsError):
        write_findings(tmp_path, "agent", 1, [])


@pytest.mark.parametrize("name", ["../x", "Agent", "", "a/b"])
def test_invalid_analyzer_name(tmp_path, name):
    with pytest.raises(ValueError):
        write_findings(tmp_path, name, 0, [])


def test_no_findings_dir(tmp_path):
    assert read_findings(tmp_path) == {}
