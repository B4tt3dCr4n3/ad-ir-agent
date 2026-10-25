"""Аналізатори: rules, single_pass, agent."""

from __future__ import annotations

from collections.abc import Callable

from adir.analyzers.base import Analyzer
from adir.analyzers.rules import RulesAnalyzer

ANALYZERS: dict[str, Callable[[], Analyzer]] = {
    "rules": RulesAnalyzer,
}
