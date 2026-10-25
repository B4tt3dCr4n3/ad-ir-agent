"""Тонкий адаптер моделі: решта коду не імпортує SDK провайдера напряму."""

from __future__ import annotations

from typing import Protocol


class LLMClient(Protocol):
    model: str  # точна версія моделі, пишеться в маніфест кожного прогону
