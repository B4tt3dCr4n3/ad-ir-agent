"""ElasticSource — реальні події й алерти з Elastic за вікном прогону.

Використовується лише командою `collect` для створення замороженого знімка
(docs/decisions/0001). Відображення полів звірене з реальними документами
лабораторії (ECS + winlog + поля детекційних алертів Kibana).

Мапери (`hit_to_event`, `hit_to_alert`, `extract_techniques`) — чисті функції,
тестуються без мережі. Клієнт Elasticsearch імпортується ліниво.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import datetime
from typing import Any

from dotenv import load_dotenv

from adir.schemas import Alert, Event

# Data streams Windows-подій (ignore_unavailable прибирає відсутні)
EVENT_INDICES = (
    "logs-system.security-*",
    "logs-system.system-*",
    "logs-windows.sysmon_operational-*",
)
ALERT_INDICES = (".internal.alerts-security.alerts-*",)

_PAGE = 1000


def _get(doc: dict, path: str) -> Any:
    """Дістати значення за крапковим шляхом (поля можуть бути вкладені або пласкі)."""
    if path in doc:
        return doc[path]
    cur: Any = doc
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def extract_techniques(threat: list | None) -> list[str]:
    """kibana.alert.rule.threat[].technique[].id (+ subtechnique) -> список id."""
    ids: list[str] = []
    for block in threat or []:
        for tech in block.get("technique", []):
            if tech.get("id"):
                ids.append(tech["id"])
            for sub in tech.get("subtechnique", []):
                if sub.get("id"):
                    ids.append(sub["id"])
    # унікальні зі збереженням порядку
    return list(dict.fromkeys(ids))


# ECS-поля, які інтеграція Elastic виносить з winlog.event_data у топ-рівень документа
# (process.*, network.*, file.*). Колектор читав лише winlog.event_data і через це губив
# найважливіші поля Sysmon-1 — Image/CommandLine — тож SMB-латерал (`net use \\host\c$`)
# був невидимий аналізаторам. Повертаємо ці поля в raw під Sysmon-іменами (ADR 0024).
_ECS_RAW_FIELDS: dict[str, str] = {
    "process.command_line": "CommandLine",
    "process.executable": "Image",
    "process.name": "ProcessName",
    "process.pid": "ProcessId",
    "process.args": "ProcessArgs",
    "process.parent.command_line": "ParentCommandLine",
    "process.parent.executable": "ParentImage",
    "process.parent.name": "ParentProcessName",
    "source.ip": "SourceIp",
    "source.port": "SourcePort",
    "destination.ip": "DestinationIp",
    "destination.port": "DestinationPort",
    "file.path": "TargetFilename",
    "user.name": "User",
}


def _build_raw(src: dict) -> dict:
    """winlog.event_data + ECS-поля, винесені інтеграцією назовні (ADR 0024)."""
    raw = dict(_get(src, "winlog.event_data") or {})
    for ecs_key, out_key in _ECS_RAW_FIELDS.items():
        if out_key in raw:
            continue
        val = _get(src, ecs_key)
        if val is not None:
            raw[out_key] = val
    return raw


def hit_to_event(hit: dict) -> Event:
    src = hit.get("_source", hit)
    return Event(
        event_id=hit.get("_id", ""),
        timestamp=_get(src, "@timestamp"),
        host=_get(src, "host.name") or "",
        channel=_get(src, "winlog.channel") or "",
        code=str(_get(src, "event.code") or ""),
        account=_get(src, "user.name"),
        raw=_build_raw(src),
    )


def hit_to_alert(hit: dict) -> Alert:
    src = hit.get("_source", hit)
    version = _get(src, "kibana.alert.rule.version")
    return Alert(
        alert_id=hit.get("_id", ""),
        timestamp=_get(src, "kibana.alert.original_time") or _get(src, "@timestamp"),
        rule_id=_get(src, "kibana.alert.rule.uuid") or "",
        rule_name=_get(src, "kibana.alert.rule.name") or "",
        rule_version=int(version) if isinstance(version, int) else None,
        severity=_get(src, "kibana.alert.severity"),
        host=_get(src, "host.name"),
        account=_get(src, "user.name"),
        technique_ids=extract_techniques(_get(src, "kibana.alert.rule.threat")),
    )


class ElasticSource:
    def __init__(
        self,
        client,
        event_indices: tuple[str, ...] = EVENT_INDICES,
        alert_indices: tuple[str, ...] = ALERT_INDICES,
    ) -> None:
        self._client = client
        self._event_indices = ",".join(event_indices)
        self._alert_indices = ",".join(alert_indices)

    @classmethod
    def from_env(cls, **kwargs) -> ElasticSource:
        """Клієнт за ELASTIC_URL / ELASTIC_API_KEY (read-only) з .env."""
        from elasticsearch import Elasticsearch

        load_dotenv()
        url = os.environ.get("ELASTIC_URL", "")
        if not url:
            raise RuntimeError("ELASTIC_URL не задано (див. .env.example)")
        api_key = os.environ.get("ELASTIC_API_KEY") or None
        verify = os.environ.get("ELASTIC_VERIFY_CERTS", "true").lower() != "false"
        client = Elasticsearch(url, api_key=api_key, verify_certs=verify, request_timeout=60)
        return cls(client, **kwargs)

    def _scan(self, index: str, time_field: str, start: datetime, end: datetime) -> Iterator[dict]:
        # scroll через helpers.scan: порядок за _doc (не важливий — знімок пересортує
        # FileSource), без сортування по _id (на ньому fielddata заборонено).
        from elasticsearch.helpers import scan

        query = {"range": {time_field: {"gte": start.isoformat(), "lte": end.isoformat()}}}
        yield from scan(
            self._client,
            index=index,
            query={"query": query},
            size=_PAGE,
            preserve_order=False,
            ignore_unavailable=True,
            allow_no_indices=True,
        )

    def events(self, start: datetime, end: datetime) -> Iterator[Event]:
        for hit in self._scan(self._event_indices, "@timestamp", start, end):
            yield hit_to_event(hit)

    def alerts(self, start: datetime, end: datetime) -> Iterator[Alert]:
        for hit in self._scan(self._alert_indices, "kibana.alert.original_time", start, end):
            yield hit_to_alert(hit)

    def clock_skew(self, start: datetime, end: datetime) -> dict[str, float]:
        """Зсув годинника кожного хоста, с: max(event.created) − max(event.ingested).

        event.created ставить агент за годинником VM, event.ingested — Elasticsearch
        за своїм. Вікно відбирається за event.ingested: при зсуві пошук за
        @timestamp якраз нічого не знаходить.
        """
        resp = self._client.search(
            index=self._event_indices,
            size=0,
            ignore_unavailable=True,
            allow_no_indices=True,
            query={"range": {"event.ingested": {"gte": start.isoformat(), "lte": end.isoformat()}}},
            aggs={
                "hosts": {
                    "terms": {"field": "host.name", "size": 100},
                    "aggs": {
                        "created": {"max": {"field": "event.created"}},
                        "ingested": {"max": {"field": "event.ingested"}},
                    },
                }
            },
        )
        return skew_from_buckets(resp["aggregations"]["hosts"]["buckets"])


def skew_from_buckets(buckets: list[dict]) -> dict[str, float]:
    """terms-бакети з max(created)/max(ingested) (мс) -> {host: зсув, с}."""
    skew = {}
    for b in buckets:
        created = b.get("created", {}).get("value")
        ingested = b.get("ingested", {}).get("value")
        if created is None or ingested is None:
            continue
        skew[b["key"]] = (created - ingested) / 1000.0
    return skew


def skewed_hosts(skew: dict[str, float], max_seconds: float) -> dict[str, float]:
    """Хости, у яких |зсув| перевищує допуск."""
    return {h: s for h, s in skew.items() if abs(s) > max_seconds}
