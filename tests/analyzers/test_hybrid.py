"""Hybrid: тригер за алертами SIEM + засів зачіпок у перше повідомлення."""

import json
from datetime import UTC, datetime, timedelta

from adir.analyzers.hybrid import HybridAnalyzer, _leads_block
from adir.llm.base import ConverseResult, ToolUse, Usage
from adir.llm.fake import FakeConverseLLM
from adir.schemas import Alert, Event

T0 = datetime(2026, 10, 25, 12, 0, tzinfo=UTC)
W0, W1 = T0 - timedelta(minutes=5), T0 + timedelta(minutes=5)


def ev(n, code="4769", host="dc01", account="user.a"):
    return Event(event_id=f"e{n}", timestamp=T0 + timedelta(seconds=n), host=host,
                 channel="Security", code=code, account=account, raw={})


def al(n, rule="Kerberoasting", host="dc01", account="user.a", techniques=("T1558.003",)):
    return Alert(alert_id=f"a{n}", timestamp=T0 + timedelta(seconds=n), rule_id="r1",
                 rule_name=rule, host=host, account=account, technique_ids=list(techniques))


class Source:
    def __init__(self, events, alerts):
        self._events, self._alerts = events, alerts

    def events(self, start, end):
        return (e for e in self._events if start <= e.timestamp <= end)

    def alerts(self, start, end):
        return (a for a in self._alerts if start <= a.timestamp <= end)


def cr(text="", tool_uses=None, stop="end_turn"):
    return ConverseResult(text=text, tool_uses=tool_uses or [], stop_reason=stop,
                          model="fake", usage=Usage(10, 5))


def submit(findings):
    return cr(tool_uses=[ToolUse(id="t1", name="submit_findings", input={"findings": findings})],
              stop="tool_use")


def test_not_triggered_without_alerts():
    """Немає алертів SIEM -> агент не запускається, 0 викликів LLM, 0 висновків."""
    llm = FakeConverseLLM(responder=lambda messages, step: submit([]))
    a = HybridAnalyzer(llm)
    assert a.analyze(Source([ev(1), ev(2)], alerts=[]), W0, W1) == []
    assert a.last_run.triggered is False
    assert a.last_run.steps == []  # жодного кроку -> жодного виклику LLM
    assert llm.transcripts == []


def test_triggered_seeds_leads_into_first_message():
    """Є алерт -> агент стартує; перше повідомлення містить зачіпки SIEM як дані."""
    llm = FakeConverseLLM(responder=lambda messages, step: submit(
        [{"technique_id": "T1558.003", "timestamp": "2026-10-25T12:00:01+00:00", "host": "dc01"}]
    ))
    a = HybridAnalyzer(llm)
    findings = a.analyze(Source([ev(1)], alerts=[al(1)]), W0, W1)
    assert [f.technique_id for f in findings] == ["T1558.003"]
    assert findings[0].analyzer == "hybrid"
    assert a.last_run.triggered is True
    first_user_msg = llm.transcripts[0][0].text
    assert "<siem_alerts>" in first_user_msg and "Kerberoasting" in first_user_msg


def test_leads_group_by_rule_and_host():
    block = json.loads(_leads_block([
        al(1, rule="Kerberoasting", host="dc01"),
        al(2, rule="Kerberoasting", host="dc01"),
        al(3, rule="LSASS", host="srv02", account="svc", techniques=("T1003.001",)),
    ]))
    assert len(block) == 2
    kerb = next(g for g in block if g["rule"] == "Kerberoasting")
    assert kerb["host"] == "dc01" and kerb["alerts"] == 2
    assert kerb["techniques"] == ["T1558.003"]
