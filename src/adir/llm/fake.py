"""Детерміновані фейкові LLM для тестів (без мережі й ключа).

FakeLLM — для structured() (single_pass): віддає задану відповідь і записує
(system, data), щоб перевірити відсутність витоку еталону.
FakeConverseLLM — для converse() (agent): проганяє сценарій відповідей крок за
кроком, записуючи транскрипт, який отримав на кожному кроці.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from pydantic import BaseModel

from adir.llm.base import ConverseResult, LLMResult, Msg, T, ToolSpec, Usage


@dataclass
class Call:
    system: str
    data: str
    max_tokens: int


@dataclass
class FakeLLM:
    responder: Callable[[str], BaseModel]  # від `data` (JSON-рядок) до відповіді схеми
    model: str = "fake-model"
    usage: Usage = field(default_factory=lambda: Usage(100, 50))
    calls: list[Call] = field(default_factory=list)

    def structured(self, system: str, data: str, schema: type[T], max_tokens: int) -> LLMResult[T]:
        self.calls.append(Call(system, data, max_tokens))
        result = self.responder(data)
        if not isinstance(result, schema):
            raise TypeError(f"responder повернув {type(result)}, очікувалось {schema}")
        return LLMResult(data=result, model=self.model, usage=self.usage)


@dataclass
class FakeConverseLLM:
    # функція від (копія транскрипту, кроки) до відповіді; викликається щокроку
    responder: Callable[[list[Msg], int], ConverseResult]
    model: str = "fake-model"
    transcripts: list[list[Msg]] = field(default_factory=list)
    step: int = 0

    def converse(
        self, system: str, messages: list[Msg], tools: list[ToolSpec], max_tokens: int
    ) -> ConverseResult:
        # копія, щоб подальші мутації транскрипту не псували запис
        self.transcripts.append(
            [Msg(m.role, m.text, list(m.tool_uses), list(m.tool_results)) for m in messages]
        )
        result = self.responder(messages, self.step)
        self.step += 1
        return result
