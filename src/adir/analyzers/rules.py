"""Baseline: алерти вбудованих правил Elastic -> Finding.

Кожна техніка ATT&CK з threat-мапінгу правила дає окремий Finding. Алерти без
мапінгу на техніку пропускаються: їх неможливо зіставити з еталоном.
Alert.timestamp — час вихідної події (kibana.alert.original_time), а не час
спрацювання правила; це забезпечує ElasticSource.
"""

from __future__ import annotations

from datetime import datetime

from adir.collector.source import EventSource
from adir.schemas import Finding


class RulesAnalyzer:
    name = "rules"
    deterministic = True

    def analyze(self, source: EventSource, start: datetime, end: datetime) -> list[Finding]:
        return [
            Finding(
                analyzer=self.name,
                technique_id=technique,
                timestamp=alert.timestamp,
                host=alert.host,
                account=alert.account,
                summary=alert.rule_name,
                # alert_id у evidence -> метрики можуть згорнути per-technique-висновки
                # назад до рівня алерту (alert-level precision, ADR 0023)
                evidence_event_ids=[alert.alert_id],
            )
            for alert in source.alerts(start, end)
            for technique in alert.technique_ids
        ]
