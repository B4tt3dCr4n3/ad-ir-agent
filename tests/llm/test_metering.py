"""MeteredLLM: прозорий облік викликів, токенів і фактичної моделі."""

from pydantic import BaseModel

from adir.llm.base import ConverseResult, Usage
from adir.llm.fake import FakeConverseLLM, FakeLLM
from adir.llm.metering import MeteredLLM


class Out(BaseModel):
    x: int


def test_structured_accumulates_and_resets():
    llm = MeteredLLM(FakeLLM(responder=lambda data: Out(x=1)))
    llm.structured("s", "d", Out, 10)
    llm.structured("s", "d", Out, 10)
    m = llm.meter
    assert (m.calls, m.input_tokens, m.output_tokens, m.model) == (2, 200, 100, "fake-model")
    llm.reset()
    assert (llm.meter.calls, llm.meter.input_tokens, llm.meter.model) == (0, 0, None)


def test_converse_recorded_and_result_passed_through():
    result = ConverseResult("ok", [], "end_turn", "fake-converse", Usage(7, 3))
    llm = MeteredLLM(FakeConverseLLM(responder=lambda msgs, step: result))
    assert llm.converse("s", [], [], 10) is result  # аналізатор бачить ту саму відповідь
    assert (llm.meter.calls, llm.meter.input_tokens, llm.meter.output_tokens) == (1, 7, 3)
    assert llm.meter.model == "fake-converse"
