"""Детермінований фейковий LLM для тестів (без мережі й ключа).

Віддає заздалегідь задану відповідь і записує отримані (system, data), щоб тести
могли перевірити, що в промпт не потрапив еталон чи цільовий акаунт.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from pydantic import BaseModel

from adir.llm.base import LLMResult, T, Usage


@dataclass
class Call:
    system: str
    data: str
    max_tokens: int


@dataclass
class FakeLLM:
    # функція від розпарсеного `data` (JSON-рядок) до відповіді потрібної схеми
    responder: Callable[[str], BaseModel]
    model: str = "fake-model"
    usage: Usage = field(default_factory=lambda: Usage(100, 50))
    calls: list[Call] = field(default_factory=list)

    def structured(self, system: str, data: str, schema: type[T], max_tokens: int) -> LLMResult[T]:
        self.calls.append(Call(system, data, max_tokens))
        result = self.responder(data)
        if not isinstance(result, schema):
            raise TypeError(f"responder повернув {type(result)}, очікувалось {schema}")
        return LLMResult(data=result, model=self.model, usage=self.usage)
