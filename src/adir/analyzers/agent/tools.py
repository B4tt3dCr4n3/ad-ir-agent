"""Read-only інструменти агента над замороженим знімком подій.

Усі інструменти лише читають EventSource у межах вікна прогону. Жодних дій на
хостах, жодного запису (інваріант CLAUDE.md). submit_findings — термінальний:
ним агент завершує розслідування.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime

from adir.analyzers.single_pass import event_payload
from adir.collector.source import EventSource
from adir.llm.base import ToolSpec
from adir.schemas import Event

SEARCH_LIMIT = 50

TOOLS: list[ToolSpec] = [
    ToolSpec(
        name="count_events",
        description=(
            "Порахувати події у вікні, згруповані за полем: code, channel, host або account."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "group_by": {"type": "string", "enum": ["code", "channel", "host", "account"]}
            },
            "required": ["group_by"],
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        name="search_events",
        description=(
            "Знайти події за фільтрами (усі опційні): code, channel, host, "
            f"account_contains. Повертає до {SEARCH_LIMIT} подій, відсортованих за часом."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "code": {"type": "string"},
                "channel": {"type": "string"},
                "host": {"type": "string"},
                "account_contains": {"type": "string"},
            },
            "additionalProperties": False,
        },
    ),
    ToolSpec(
        name="submit_findings",
        description=(
            "Завершити розслідування і подати перелік виявлених технік. "
            "findings — список об'єктів {technique_id, timestamp, host, account, "
            "summary, evidence_event_ids}. Порожній список, якщо нічого не виявлено."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "technique_id": {"type": "string"},
                            "timestamp": {"type": "string"},
                            "host": {"type": "string"},
                            "account": {"type": "string"},
                            "summary": {"type": "string"},
                            "evidence_event_ids": {"type": "array", "items": {"type": "string"}},
                        },
                        "required": ["technique_id", "timestamp"],
                        "additionalProperties": False,
                    },
                }
            },
            "required": ["findings"],
            "additionalProperties": False,
        },
    ),
]

TOOL_NAMES = frozenset(t.name for t in TOOLS)
SUBMIT_TOOL = "submit_findings"


class EventTools:
    """Виконавець інструментів над подіями одного вікна."""

    def __init__(self, source: EventSource, start: datetime, end: datetime) -> None:
        self._events: list[Event] = sorted(source.events(start, end), key=lambda e: e.timestamp)

    def run(self, name: str, args: dict) -> str:
        if name == "count_events":
            return self._count(args.get("group_by", "code"))
        if name == "search_events":
            return self._search(args)
        raise ValueError(f"невідомий інструмент: {name}")

    def _count(self, group_by: str) -> str:
        counts = Counter(
            getattr(e, group_by) if group_by != "account" else (e.account or "—")
            for e in self._events
        )
        return json.dumps(dict(counts.most_common()), ensure_ascii=False)

    def _search(self, args: dict) -> str:
        code = args.get("code")
        channel = args.get("channel")
        host = args.get("host")
        account_contains = (args.get("account_contains") or "").casefold() or None
        hits = []
        for e in self._events:
            if code and e.code != code:
                continue
            if channel and e.channel != channel:
                continue
            if host and e.host.casefold() != host.casefold():
                continue
            if account_contains and account_contains not in (e.account or "").casefold():
                continue
            hits.append(e)
        payload = {
            "total": len(hits),
            "returned": min(len(hits), SEARCH_LIMIT),
            "events": [event_payload(e) for e in hits[:SEARCH_LIMIT]],
        }
        return json.dumps(payload, ensure_ascii=False)
