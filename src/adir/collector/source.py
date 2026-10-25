"""Джерела подій: read-only інтерфейс, спільний для collector і аналізаторів.

Аналізатори працюють лише із замороженим знімком прогону (FileSource),
див. docs/decisions/0001-frozen-event-snapshot.md. ElasticSource використовується
тільки командою `collect` для створення знімка.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from typing import Protocol

from adir.schemas import Alert, Event


class EventSource(Protocol):
    def events(self, start: datetime, end: datetime) -> Iterator[Event]: ...

    def alerts(self, start: datetime, end: datetime) -> Iterator[Alert]: ...
