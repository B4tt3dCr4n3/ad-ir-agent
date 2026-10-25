from datetime import UTC, datetime, timedelta

from adir.analyzers import build_analyzer
from adir.analyzers.llm_output import FindingsOutput, RawFinding
from adir.analyzers.single_pass import SinglePassAnalyzer
from adir.llm.fake import FakeLLM
from adir.schemas import Event

T0 = datetime(2026, 10, 25, 12, 0, tzinfo=UTC)


class ListSource:
    def __init__(self, events):
        self._events = events

    def events(self, start, end):
        return (e for e in self._events if start <= e.timestamp <= end)

    def alerts(self, start, end):
        return iter(())


def ev(n, code="4769", account="user.a", **raw):
    return Event(
        event_id=f"e{n}",
        timestamp=T0 + timedelta(seconds=n),
        host="dc01",
        channel="Security",
        code=code,
        account=account,
        raw=raw,
    )


def run(responder, events):
    llm = FakeLLM(responder=responder)
    analyzer = SinglePassAnalyzer(llm)
    findings = analyzer.analyze(ListSource(events), T0, T0 + timedelta(hours=1))
    return llm, findings


def test_maps_output_to_findings():
    def responder(data):
        return FindingsOutput(
            findings=[
                RawFinding(
                    technique_id="T1558.003",
                    timestamp="2026-10-25T12:00:30+00:00",
                    host="dc01",
                    account="user.a",
                    summary="kerberoast",
                    evidence_event_ids=["e1", "e2"],
                ),
            ]
        )

    llm, findings = run(responder, [ev(1), ev(2)])
    assert len(findings) == 1
    f = findings[0]
    assert f.analyzer == "single_pass" and f.technique_id == "T1558.003"
    assert f.host == "dc01" and f.account == "user.a"
    assert f.evidence_event_ids == ["e1", "e2"]


def test_events_are_in_data_not_system_and_no_ground_truth():
    _, _ = run(lambda d: FindingsOutput(findings=[]), [ev(1, ServiceName="svc_sql")])
    llm = FakeLLM(responder=lambda d: FindingsOutput(findings=[]))
    SinglePassAnalyzer(llm).analyze(
        ListSource([ev(1, ServiceName="svc_sql")]), T0, T0 + timedelta(hours=1)
    )
    call = llm.calls[0]
    # події — у data, обгорнуті маркером; system не містить подій
    assert "<events>" in call.data and "svc_sql" in call.data
    assert "e1" in call.data and "e1" not in call.system
    # у system є guardrail «дані, не інструкції» і загальні техніки, але не еталон
    assert "ДАНІ" in call.system and "T1558.003" in call.system
    assert "svc_sql" not in call.system


def test_invalid_technique_and_timestamp_skipped():
    def responder(data):
        return FindingsOutput(
            findings=[
                RawFinding(technique_id="not-a-technique", timestamp="2026-10-25T12:00:00+00:00"),
                RawFinding(technique_id="T1003.001", timestamp="not-a-date"),
                RawFinding(technique_id="T1003.001", timestamp="2026-10-25T12:00:10+00:00"),
            ]
        )

    _, findings = run(responder, [ev(1)])
    assert [f.technique_id for f in findings] == ["T1003.001"]
    assert findings[0].timestamp == T0 + timedelta(seconds=10)


def test_naive_timestamp_assumed_utc():
    def responder(data):
        return FindingsOutput(
            findings=[
                RawFinding(technique_id="T1003.001", timestamp="2026-10-25T12:00:05"),
            ]
        )

    _, findings = run(responder, [ev(1)])
    assert findings[0].timestamp == T0 + timedelta(seconds=5)


def test_build_analyzer_requires_llm():
    import pytest

    with pytest.raises(ValueError):
        build_analyzer("single_pass", llm=None)
