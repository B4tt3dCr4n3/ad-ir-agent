"""Тонкий адаптер моделі: решта коду не імпортує SDK провайдера напряму.

Два режими:
- structured(): один виклик з відповіддю за pydantic-схемою (single_pass);
- converse(): крок діалогу з tool calling (agent) — нормалізовані типи, щоб цикл
  агента й тести не залежали від формату блоків провайдера.

Локальна модель не реалізована, але інтерфейс лишає цю можливість відкритою.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Generic, Protocol, TypeVar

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


# --- tool calling (нормалізовані типи) ------------------------------------------------


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]


@dataclass(frozen=True)
class ToolUse:
    id: str
    name: str
    input: dict[str, Any]


@dataclass
class Msg:
    """Нейтральне повідомлення транскрипту діалогу."""

    role: str  # "user" | "assistant" | "tool_results"
    text: str = ""
    tool_uses: list[ToolUse] = field(default_factory=list)  # для assistant
    tool_results: list[tuple[str, str]] = field(default_factory=list)  # (tool_use_id, content)


@dataclass(frozen=True)
class ConverseResult:
    text: str
    tool_uses: list[ToolUse]
    stop_reason: str
    model: str
    usage: Usage


class LLMClient(Protocol):
    model: str  # точна версія моделі, пишеться в маніфест кожного прогону

    def structured(self, system: str, data: str, schema: type[T], max_tokens: int) -> LLMResult[T]:
        """Відповідь за схемою `schema`. `system` — інструкції, `data` — лог як дані."""
        ...

    def converse(
        self, system: str, messages: list[Msg], tools: list[ToolSpec], max_tokens: int
    ) -> ConverseResult:
        """Один крок діалогу з доступними інструментами."""
        ...
