"""Аналізатори: rules, single_pass, agent."""

from __future__ import annotations

from adir.analyzers.base import Analyzer
from adir.analyzers.rules import RulesAnalyzer
from adir.analyzers.single_pass import SinglePassAnalyzer
from adir.llm.base import LLMClient

# Аналізатори, яким потрібен LLM-клієнт (решта будуються без нього)
NEEDS_LLM = frozenset({"single_pass", "agent"})
ANALYZER_NAMES = ("rules", "single_pass")


def build_analyzer(name: str, llm: LLMClient | None = None) -> Analyzer:
    if name == "rules":
        return RulesAnalyzer()
    if name == "single_pass":
        if llm is None:
            raise ValueError("single_pass потребує LLM-клієнта")
        return SinglePassAnalyzer(llm)
    raise ValueError(f"невідомий аналізатор: {name!r}")
