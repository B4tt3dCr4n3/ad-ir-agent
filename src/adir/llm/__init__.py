"""Адаптер LLM (Anthropic API; локальна модель не реалізується)."""

from __future__ import annotations

from adir.config import env
from adir.llm.anthropic_client import AnthropicLLM
from adir.llm.base import LLMClient


def get_llm() -> LLMClient:
    """Хмарний клієнт за змінними оточення ANTHROPIC_MODEL / ANTHROPIC_API_KEY."""
    return AnthropicLLM(model=env("ANTHROPIC_MODEL"), api_key=env("ANTHROPIC_API_KEY"))
