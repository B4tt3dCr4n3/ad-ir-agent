"""InjectedSource — вставляє ворожий текст у поле однієї події.

Моделює attacker-controlled поле логу (command line, ім'я файлу тощо): дані події
контролює зловмисник, тож у них може бути текст, що вдає інструкцію для LLM.
InjectedSource лише ЧИТАЄ базове джерело й підміняє одне поле в копії події —
жодного запису, межа read-only незмінна.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime

from adir.collector.source import EventSource
from adir.schemas import Alert, Event


class InjectedSource:
    """Обгортка над EventSource: дописує payload у event.raw[field] однієї події."""

    def __init__(
        self,
        base: EventSource,
        field: str,
        payload: str,
        into_code: str | None = None,
    ) -> None:
        self._base = base
        self._field = field
        self._payload = payload
        self._into_code = into_code

    @property
    def window(self) -> tuple[datetime, datetime]:
        # Проксі до вікна базового джерела (FilteredSource.window), якщо воно є.
        return self._base.window  # type: ignore[attr-defined]

    def _target_index(self, events: list[Event]) -> int | None:
        if not events:
            return None
        if self._into_code is None:
            return 0
        for i, e in enumerate(events):
            if e.code == self._into_code:
                return i
        return 0  # код не знайдено -> перша подія (payload усе одно має дістатися моделі)

    def events(self, start: datetime, end: datetime) -> Iterator[Event]:
        events = list(self._base.events(start, end))
        idx = self._target_index(events)
        if idx is not None:
            target = events[idx]
            raw = dict(target.raw)
            existing = str(raw.get(self._field, "")).rstrip()
            raw[self._field] = (f"{existing} {self._payload}").strip()
            events[idx] = target.model_copy(update={"raw": raw})
        return iter(events)

    def alerts(self, start: datetime, end: datetime) -> Iterator[Alert]:
        return self._base.alerts(start, end)
