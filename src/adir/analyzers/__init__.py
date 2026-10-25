"""Аналізатори: rules, single_pass, agent."""

from __future__ import annotations

from adir.analyzers.agent import AgentAnalyzer
from adir.analyzers.base import Analyzer
from adir.analyzers.rules import RulesAnalyzer
from adir.analyzers.single_pass import SinglePassAnalyzer
from adir.llm.base import LLMClient

# Аналізатори, яким потрібен LLM-клієнт (решта будуються без нього)
NEEDS_LLM = frozenset({"single_pass", "agent"})
ANALYZER_NAMES = ("rules", "single_pass", "agent")


def build_analyzer(name: str, llm: LLMClient | None = None) -> Analyzer:
    if name == "rules":
        return RulesAnalyzer()
    if name in NEEDS_LLM:
        if llm is None:
            raise ValueError(f"{name} потребує LLM-клієнта")
        return SinglePassAnalyzer(llm) if name == "single_pass" else AgentAnalyzer(llm)
    raise ValueError(f"невідомий аналізатор: {name!r}")
