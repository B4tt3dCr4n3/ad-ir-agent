"""Спільний інтерфейс аналізаторів."""

from __future__ import annotations

from typing import Protocol

from adir.collector.source import EventSource
from adir.schemas import Finding, RunManifest


class Analyzer(Protocol):
    name: str

    def analyze(self, source: EventSource, manifest: RunManifest) -> list[Finding]: ...
