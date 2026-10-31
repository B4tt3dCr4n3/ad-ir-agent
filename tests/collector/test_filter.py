from datetime import UTC, datetime, timedelta

from adir.collector.filter import EventFilterConfig, FilteredSource
from adir.collector.snapshot import write_snapshot
from adir.collector.source import FileSource
from adir.schemas import Event, RunManifest
from adir.synthetic.generator import SCENARIOS, generate_run

T0 = datetime(2026, 10, 25, 12, 0, tzinfo=UTC)
MANIFEST = RunManifest(
    run_id="r",
    scenario="test",
    window_start=T0,
    window_end=T0 + timedelta(minutes=10),
    created_at=T0,
)


class ListSource:
    def __init__(self, events):
        self._events = events

    def events(self, start, end):
        return (e for e in self._events if start <= e.timestamp <= end)

    def alerts(self, start, end):
        return iter(())


def ev(n, minute=1, channel="Security", code="4624", account="user.a", **raw):
    return Event(
        event_id=f"e{n}",
        timestamp=T0 + timedelta(minutes=minute),
        host="h",
        channel=channel,
        code=code,
        account=account,
        raw=raw,
    )


def cfg(**kw):
    base = {"window_buffer_minutes": 2, "allow": {"Security": ["4624"]}}
    return EventFilterConfig.model_validate({**base, **kw})


def ids(source):
    return [e.event_id for e in source.events(T0 - timedelta(days=1), T0 + timedelta(days=1))]


def test_window_with_buffer():
    events = [ev(1, minute=-3), ev(2, minute=-2), ev(3, minute=12), ev(4, minute=13)]
    assert ids(FilteredSource(ListSource(events), cfg(), MANIFEST)) == ["e2", "e3"]


def test_allowlist_is_per_channel():
    events = [ev(1), ev(2, code="4688"), ev(3, channel="Microsoft-Windows-Sysmon/Operational")]
    assert ids(FilteredSource(ListSource(events), cfg(), MANIFEST)) == ["e1"]


def test_ignore_accounts_patterns_case_insensitive():
    events = [ev(1, account="DC01$"), ev(2, account="user.a"), ev(3, account=None)]
    config = cfg(noise={"ignore_accounts": ["*$"]})
    assert ids(FilteredSource(ListSource(events), config, MANIFEST)) == ["e2", "e3"]


def test_drop_rule_scoped_by_code_and_account():
    # 4662 від комп'ютерного акаунта (штатна реплікація DC) відкидається;
    # 4662 від користувача (DCSync) лишається; інший код з тим самим акаунтом не зачеплено.
    base = {"window_buffer_minutes": 2, "allow": {"Security": ["4624", "4662"]}}
    config = EventFilterConfig.model_validate(
        {**base, "noise": {"drop": [{"code": "4662", "account": "*$"}]}}
    )
    events = [
        ev(1, code="4662", account="HOTH$"),  # DC replication -> drop
        ev(2, code="4662", account="darth.vader"),  # user-initiated DCSync -> keep
        ev(3, code="4624", account="MUSTAFAR$"),  # інший код -> не зачеплено drop-правилом
    ]
    assert ids(FilteredSource(ListSource(events), config, MANIFEST)) == ["e2", "e3"]


def test_deduplicate_identical_events_only():
    events = [ev(1, LogonType="3"), ev(2, minute=2, LogonType="3"), ev(3, LogonType="2")]
    assert len(ids(FilteredSource(ListSource(events), cfg(), MANIFEST))) == 3
    deduped = FilteredSource(ListSource(events), cfg(noise={"deduplicate": True}), MANIFEST)
    assert ids(deduped) == ["e1", "e3"]


def test_repo_config_keeps_attack_traces(tmp_path):
    """Фільтр з репозиторію не повинен відкидати ключові сліди технік scope."""
    config = EventFilterConfig.load()
    for scenario in SCENARIOS:
        run = generate_run(scenario, T0)
        run_dir = tmp_path / scenario
        write_snapshot(run_dir, run.events, run.alerts)
        filtered = FilteredSource(FileSource(run_dir), config, run.manifest)
        kept = list(filtered.events(run.manifest.window_start, run.manifest.window_end))
        for step in run.steps:
            if step.observable:
                assert any(step.start <= e.timestamp <= step.end for e in kept), step.technique_id
