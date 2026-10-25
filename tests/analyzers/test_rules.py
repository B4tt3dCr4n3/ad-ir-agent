from datetime import UTC, datetime, timedelta

from adir.analyzers.rules import RulesAnalyzer
from adir.schemas import Alert

T0 = datetime(2026, 10, 25, 12, 0, tzinfo=UTC)


class AlertSource:
    def __init__(self, alerts):
        self._alerts = alerts

    def events(self, start, end):
        return iter(())

    def alerts(self, start, end):
        return (a for a in self._alerts if start <= a.timestamp <= end)


def alert(n, techniques, minute=1):
    return Alert(
        alert_id=f"a{n}",
        timestamp=T0 + timedelta(minutes=minute),
        rule_id=f"r{n}",
        rule_name=f"Rule {n}",
        host="dc01",
        account="adm",
        technique_ids=techniques,
    )


def test_one_finding_per_technique_and_unmapped_skipped():
    source = AlertSource(
        [
            alert(1, ["T1021.002", "T1569.002"]),
            alert(2, []),
            alert(3, ["T1003.001"], minute=60),  # поза вікном
        ]
    )
    findings = RulesAnalyzer().analyze(source, T0, T0 + timedelta(minutes=10))
    assert [f.technique_id for f in findings] == ["T1021.002", "T1569.002"]
    f = findings[0]
    assert (f.analyzer, f.host, f.account, f.summary) == ("rules", "dc01", "adm", "Rule 1")
    assert f.timestamp == T0 + timedelta(minutes=1)
