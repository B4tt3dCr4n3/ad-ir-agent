"""Джерела подій: read-only інтерфейс, спільний для collector і аналізаторів.

Аналізатори працюють лише із замороженим знімком прогону (FileSource),
див. docs/decisions/0001-frozen-event-snapshot.md. ElasticSource використовується
тільки командою `collect` для створення знімка.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Protocol

from adir.collector.snapshot import ALERTS, EVENTS, read_ndjson
from adir.schemas import Alert, Event


class EventSource(Protocol):
    def events(self, start: datetime, end: datetime) -> Iterator[Event]: ...

    def alerts(self, start: datetime, end: datetime) -> Iterator[Alert]: ...


class FileSource:
    """Заморожений знімок прогону з runs/<run_id>/; межі інтервалу включні."""

    def __init__(self, run_dir: Path) -> None:
        self._events = sorted(read_ndjson(run_dir / EVENTS, Event), key=lambda e: e.timestamp)
        self._alerts = sorted(read_ndjson(run_dir / ALERTS, Alert), key=lambda a: a.timestamp)

    def events(self, start: datetime, end: datetime) -> Iterator[Event]:
        return (e for e in self._events if start <= e.timestamp <= end)

    def alerts(self, start: datetime, end: datetime) -> Iterator[Alert]:
        return (a for a in self._alerts if start <= a.timestamp <= end)
