"""Реалізація LLMClient через Anthropic API (хмарна Claude).

Структурований вивід — через output_config.format (json_schema); відповідь
валідуємо pydantic-ом самостійно. SDK імпортується ліниво, щоб решта пакета й
тести не залежали від наявності ключа чи самого SDK.
"""

from __future__ import annotations

from typing import Any

from adir.llm.base import ConverseResult, LLMResult, Msg, T, ToolSpec, ToolUse, Usage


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
        self._check_refusal(response)
        text = "".join(block.text for block in response.content if block.type == "text")
        return LLMResult(
            data=schema.model_validate_json(text),
            model=response.model,
            usage=Usage(response.usage.input_tokens, response.usage.output_tokens),
        )

    def converse(
        self, system: str, messages: list[Msg], tools: list[ToolSpec], max_tokens: int
    ) -> ConverseResult:
        response = self._client().messages.create(
            model=self.model,
            max_tokens=max_tokens,
            system=system,
            messages=[_to_api_message(m) for m in messages],
            tools=[
                {"name": t.name, "description": t.description, "input_schema": t.input_schema}
                for t in tools
            ],
        )
        self._check_refusal(response)
        text = "".join(b.text for b in response.content if b.type == "text")
        tool_uses = [
            ToolUse(id=b.id, name=b.name, input=dict(b.input))
            for b in response.content
            if b.type == "tool_use"
        ]
        return ConverseResult(
            text=text,
            tool_uses=tool_uses,
            stop_reason=response.stop_reason or "",
            model=response.model,
            usage=Usage(response.usage.input_tokens, response.usage.output_tokens),
        )

    @staticmethod
    def _check_refusal(response) -> None:
        if response.stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            raise RuntimeError(f"модель відмовила: {getattr(details, 'category', None)}")


def _to_api_message(msg: Msg) -> dict[str, Any]:
    if msg.role == "assistant":
        content: list[dict[str, Any]] = []
        if msg.text:
            content.append({"type": "text", "text": msg.text})
        content += [
            {"type": "tool_use", "id": tu.id, "name": tu.name, "input": tu.input}
            for tu in msg.tool_uses
        ]
        return {"role": "assistant", "content": content}
    if msg.role == "tool_results":
        return {
            "role": "user",
            "content": [
                {"type": "tool_result", "tool_use_id": tid, "content": body}
                for tid, body in msg.tool_results
            ],
        }
    return {"role": "user", "content": [{"type": "text", "text": msg.text}]}
