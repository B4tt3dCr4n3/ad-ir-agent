"""Облік вартості викликів моделі: прозора обгортка над будь-яким LLMClient.

Аналізатори й recommender про облік не знають: CLI обгортає клієнта, скидає
лічильники перед повтором і забирає підсумок після. Рахуються лише фактичні
дані провайдера (usage і model у відповіді) — без оцінок і без цін.
"""

from __future__ import annotations

from dataclasses import dataclass

from adir.llm.base import ConverseResult, LLMClient, LLMResult, Msg, T, ToolSpec, Usage


@dataclass
class Meter:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    model: str | None = None  # фактична модель з відповіді провайдера; None — викликів не було


class MeteredLLM:
    def __init__(self, inner: LLMClient) -> None:
        self._inner = inner
        self.model = inner.model
        self.meter = Meter()

    def reset(self) -> None:
        self.meter = Meter()

    def _record(self, model: str, usage: Usage) -> None:
        self.meter.calls += 1
        self.meter.input_tokens += usage.input_tokens
        self.meter.output_tokens += usage.output_tokens
        self.meter.model = model

    def structured(self, system: str, data: str, schema: type[T], max_tokens: int) -> LLMResult[T]:
        result = self._inner.structured(system, data, schema, max_tokens)
        self._record(result.model, result.usage)
        return result

    def converse(
        self, system: str, messages: list[Msg], tools: list[ToolSpec], max_tokens: int
    ) -> ConverseResult:
        result = self._inner.converse(system, messages, tools, max_tokens)
        self._record(result.model, result.usage)
        return result
