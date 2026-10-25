import json
from datetime import UTC, datetime, timedelta

from adir.analyzers.agent import AgentAnalyzer
from adir.analyzers.agent.tools import EventTools
from adir.llm.base import ConverseResult, ToolUse, Usage
from adir.llm.fake import FakeConverseLLM
from adir.schemas import Event

T0 = datetime(2026, 10, 25, 12, 0, tzinfo=UTC)
W0, W1 = T0 - timedelta(minutes=5), T0 + timedelta(minutes=5)


def ev(n, code="4769", channel="Security", host="dc01", account="user.a", **raw):
    return Event(
        event_id=f"e{n}",
        timestamp=T0 + timedelta(seconds=n),
        host=host,
        channel=channel,
        code=code,
        account=account,
        raw=raw,
    )


class ListSource:
    def __init__(self, events):
        self._events = events

    def events(self, start, end):
        return (e for e in self._events if start <= e.timestamp <= end)

    def alerts(self, start, end):
        return iter(())


def cr(text="", tool_uses=None, stop="end_turn"):
    return ConverseResult(
        text=text,
        tool_uses=tool_uses or [],
        stop_reason=stop,
        model="fake-model",
        usage=Usage(10, 5),
    )


def tu(name, inp, tid="t1"):
    return ToolUse(id=tid, name=name, input=inp)


def submit(findings, tid="t3"):
    return cr(tool_uses=[tu("submit_findings", {"findings": findings}, tid)], stop="tool_use")


# --- інструменти ---------------------------------------------------------------------


def test_tools_count_and_search():
    evs = [ev(1, code="4769"), ev(2, code="4769"), ev(3, code="4624", account="dc01$")]
    t = EventTools(ListSource(evs), W0, W1)
    assert json.loads(t.run("count_events", {"group_by": "code"})) == {"4769": 2, "4624": 1}
    res = json.loads(t.run("search_events", {"code": "4769"}))
    assert res["total"] == 2 and all(e["code"] == "4769" for e in res["events"])
    assert json.loads(t.run("search_events", {"account_contains": "DC01$"}))["total"] == 1


def test_search_limit():
    t = EventTools(ListSource([ev(i) for i in range(60)]), W0, W1)
    res = json.loads(t.run("search_events", {}))
    assert res["total"] == 60 and res["returned"] == 50 and len(res["events"]) == 50


# --- цикл агента ---------------------------------------------------------------------


def test_agent_investigates_then_submits():
    def responder(messages, step):
        if step == 0:
            return cr("розподіл", [tu("count_events", {"group_by": "code"})], stop="tool_use")
        if step == 1:
            return cr(tool_uses=[tu("search_events", {"code": "4769"}, "t2")], stop="tool_use")
        return submit(
            [
                {
                    "technique_id": "T1558.003",
                    "timestamp": "2026-10-25T12:00:01+00:00",
                    "host": "dc01",
                    "account": "user.a",
                    "evidence_event_ids": ["e1"],
                }
            ]
        )

    llm = FakeConverseLLM(responder=responder)
    a = AgentAnalyzer(llm)
    findings = a.analyze(ListSource([ev(1), ev(2), ev(3)]), W0, W1)
    assert [f.technique_id for f in findings] == ["T1558.003"]
    assert findings[0].analyzer == "agent" and findings[0].host == "dc01"
    assert a.last_run.submitted and not a.last_run.hit_step_limit
    calls = [s["tool_calls"] for s in a.last_run.journal()]
    assert calls == [["count_events"], ["search_events"], ["submit_findings"]]
    # другий крок отримав транскрипт із результатом першого інструмента
    assert any(m.role == "tool_results" for m in llm.transcripts[1])


def test_agent_step_limit_without_submit():
    def responder(messages, step):
        return cr(tool_uses=[tu("count_events", {"group_by": "code"})], stop="tool_use")

    a = AgentAnalyzer(FakeConverseLLM(responder=responder), max_steps=3)
    assert a.analyze(ListSource([ev(1)]), W0, W1) == []
    assert a.last_run.hit_step_limit and not a.last_run.submitted
    assert len(a.last_run.steps) == 3


def test_agent_reminder_on_text_only_then_submit():
    def responder(messages, step):
        return cr("не впевнений", stop="end_turn") if step == 0 else submit([])

    llm = FakeConverseLLM(responder=responder)
    a = AgentAnalyzer(llm, max_steps=5)
    assert a.analyze(ListSource([ev(1)]), W0, W1) == []
    assert a.last_run.submitted
    # на другому кроці транскрипт містить нагадування про submit_findings
    assert any("submit_findings" in m.text for m in llm.transcripts[1])


def test_agent_skips_invalid_submitted_finding():
    def responder(messages, step):
        return submit(
            [
                {"technique_id": "bad", "timestamp": "2026-10-25T12:00:00+00:00"},
                {"technique_id": "T1003.001", "timestamp": "2026-10-25T12:00:02+00:00"},
            ]
        )

    a = AgentAnalyzer(FakeConverseLLM(responder=responder))
    findings = a.analyze(ListSource([ev(1)]), W0, W1)
    assert [f.technique_id for f in findings] == ["T1003.001"]
