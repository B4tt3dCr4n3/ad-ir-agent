import pytest
from pydantic import BaseModel

from adir.llm.fake import FakeLLM


class Out(BaseModel):
    x: int


def test_fake_records_calls_and_returns():
    llm = FakeLLM(responder=lambda data: Out(x=len(data)))
    res = llm.structured("sys", "abcd", Out, max_tokens=100)
    assert res.data.x == 4
    assert res.model == "fake-model"
    assert res.usage.input_tokens == 100
    assert llm.calls[0].system == "sys" and llm.calls[0].data == "abcd"


def test_fake_type_mismatch():
    class Other(BaseModel):
        y: int

    llm = FakeLLM(responder=lambda data: Other(y=1))
    with pytest.raises(TypeError):
        llm.structured("s", "d", Out, 10)
