"""Тонкий адаптер моделі: решта коду не імпортує SDK провайдера напряму.

Адаптер приймає інструкції (system) окремо від даних (user) і повертає відповідь,
провалідовану за pydantic-схемою, разом з лічильником токенів і версією моделі
(для метрик вартості й відтворюваності). Локальна модель не реалізована, але
інтерфейс лишає цю можливість відкритою.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Generic, Protocol, TypeVar

from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)


@dataclass(frozen=True)
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0


@dataclass(frozen=True)
class LLMResult(Generic[T]):
    data: T
    model: str
    usage: Usage


class LLMClient(Protocol):
    model: str  # точна версія моделі, пишеться в маніфест кожного прогону

    def structured(self, system: str, data: str, schema: type[T], max_tokens: int) -> LLMResult[T]:
        """Відповідь за схемою `schema`. `system` — інструкції, `data` — лог як дані."""
        ...
