"""Спільний інтерфейс аналізаторів.

Аналізатор отримує лише read-only джерело подій і часове вікно — без маніфесту
й еталону (засліплення, docs/methodology.md).
"""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from adir.collector.source import EventSource
from adir.schemas import Finding


class Analyzer(Protocol):
    name: str
    deterministic: bool  # True — повтори не потрібні, рахується один прогін

    def analyze(self, source: EventSource, start: datetime, end: datetime) -> list[Finding]: ...
