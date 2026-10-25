"""Реалізація LLMClient через Anthropic API (хмарна Claude).

Структурований вивід — через output_config.format (json_schema); відповідь
валідуємо pydantic-ом самостійно. SDK імпортується ліниво, щоб решта пакета й
тести не залежали від наявності ключа чи самого SDK.
"""

from __future__ import annotations

from adir.llm.base import LLMResult, T, Usage


class AnthropicLLM:
    def __init__(self, model: str, api_key: str | None = None) -> None:
        if not model:
            raise ValueError("модель не задано (ANTHROPIC_MODEL)")
        self.model = model
        self._api_key = api_key

    def _client(self):
        import anthropic

        return (
            anthropic.Anthropic(api_key=self._api_key) if self._api_key else anthropic.Anthropic()
        )

    def structured(self, system: str, data: str, schema: type[T], max_tokens: int) -> LLMResult[T]:
        response = self._client().messages.create(
            model=self.model,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": data}],
            output_config={"format": {"type": "json_schema", "schema": schema.model_json_schema()}},
        )
        if response.stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            raise RuntimeError(f"модель відмовила: {getattr(details, 'category', None)}")
        text = "".join(block.text for block in response.content if block.type == "text")
        return LLMResult(
            data=schema.model_validate_json(text),
            model=response.model,
            usage=Usage(response.usage.input_tokens, response.usage.output_tokens),
        )
