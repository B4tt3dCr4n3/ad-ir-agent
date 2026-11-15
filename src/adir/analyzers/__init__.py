"""Аналізатори: rules, single_pass, agent."""

from __future__ import annotations

from adir.analyzers.agent import AgentAnalyzer
from adir.analyzers.base import Analyzer
from adir.analyzers.hybrid import HybridAnalyzer
from adir.analyzers.rules import RulesAnalyzer
from adir.analyzers.single_pass import SinglePassAnalyzer
from adir.llm.base import LLMClient

# Аналізатори, яким потрібен LLM-клієнт (решта будуються без нього)
NEEDS_LLM = frozenset({"single_pass", "agent", "hybrid"})
ANALYZER_NAMES = ("rules", "single_pass", "agent", "hybrid")


def build_analyzer(name: str, llm: LLMClient | None = None) -> Analyzer:
    if name == "rules":
        return RulesAnalyzer()
    if name in NEEDS_LLM:
        if llm is None:
            raise ValueError(f"{name} потребує LLM-клієнта")
        if name == "single_pass":
            return SinglePassAnalyzer(llm)
        return HybridAnalyzer(llm) if name == "hybrid" else AgentAnalyzer(llm)
    raise ValueError(f"невідомий аналізатор: {name!r}")
