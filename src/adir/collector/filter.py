"""Фільтр подій за config/event_filter.yaml (вікно, білий список Event ID, шум).

ІНВАРІАНТ (docs/methodology.md): фільтр спирається лише на загальні ознаки —
часове вікно прогону, канал і код події, загальні шаблони службових акаунтів.
Він не отримує еталон і не знає, проти якого акаунта була атака.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import datetime, timedelta
from fnmatch import fnmatchcase
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from adir.collector.source import EventSource
from adir.config import CONFIG_DIR, load_yaml
from adir.schemas import Alert, Event, RunManifest


class DropRule(BaseModel):
    """Точкове зняття фонового шуму: подія відкидається, якщо збігаються код і акаунт.

    Загальні ознаки (код події + fnmatch-шаблон акаунта), без знання цільового акаунта
    атаки. Напр. штатна реплікація DC (4662 від комп'ютерного $-акаунта) — фоновий шум,
    на відміну від DCSync, що зазвичай ініціює користувач.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    channel: str | None = None  # None = будь-який канал
    code: str
    account: str = "*"  # fnmatch-шаблон акаунта (без регістру); "*" = будь-який


class NoiseConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    deduplicate: bool = False
    ignore_accounts: list[str] = Field(default_factory=list)  # fnmatch-шаблони, без регістру
    drop: list[DropRule] = Field(default_factory=list)  # точкові правила (код+акаунт)


class EventFilterConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    window_buffer_minutes: float = Field(ge=0)
    allow: dict[str, list[str]]  # канал -> дозволені event.code
    noise: NoiseConfig = NoiseConfig()

    @property
    def window_buffer(self) -> timedelta:
        return timedelta(minutes=self.window_buffer_minutes)

    @classmethod
    def load(cls, config_dir: Path = CONFIG_DIR) -> EventFilterConfig:
        return cls.model_validate(load_yaml("event_filter", config_dir))


class FilteredSource:
    """Обгортка над EventSource, що застосовує рівні 1–3 фільтра до подій.

    Алерти не фільтруються: це вихід baseline-правил, а не вхід LLM.
    """

    def __init__(self, source: EventSource, config: EventFilterConfig, manifest: RunManifest):
        self._source = source
        self._config = config
        self._lo = manifest.window_start - config.window_buffer
        self._hi = manifest.window_end + config.window_buffer
        self._allow = {channel: set(codes) for channel, codes in config.allow.items()}
        self._ignore = [p.casefold() for p in config.noise.ignore_accounts]
        self._drop = config.noise.drop

    @property
    def window(self) -> tuple[datetime, datetime]:
        """Вікно прогону з буфером — межі, які передаються аналізаторам."""
        return self._lo, self._hi

    def _allowed(self, event: Event) -> bool:
        if event.code not in self._allow.get(event.channel, ()):
            return False
        account = (event.account or "").casefold()
        if any(fnmatchcase(account, p) for p in self._ignore):
            return False
        for rule in self._drop:
            if rule.code != event.code:
                continue
            if rule.channel is not None and rule.channel != event.channel:
                continue
            if fnmatchcase(account, rule.account.casefold()):
                return False
        return True

    def events(self, start: datetime, end: datetime) -> Iterator[Event]:
        seen: set[tuple] = set()
        for event in self._source.events(max(start, self._lo), min(end, self._hi)):
            if not self._allowed(event):
                continue
            if self._config.noise.deduplicate:
                key = (
                    event.host,
                    event.channel,
                    event.code,
                    event.account,
                    json.dumps(event.raw, sort_keys=True),
                )
                if key in seen:
                    continue
                seen.add(key)
            yield event

    def alerts(self, start: datetime, end: datetime) -> Iterator[Alert]:
        return self._source.alerts(start, end)
