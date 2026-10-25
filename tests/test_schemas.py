from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from adir.schemas import GroundTruthStep, parent_technique

T0 = datetime(2026, 10, 25, 12, 0, tzinfo=UTC)


def test_parent_technique():
    assert parent_technique("T1558.003") == "T1558"
    assert parent_technique("T1558") == "T1558"


def test_invalid_technique_rejected():
    with pytest.raises(ValidationError):
        GroundTruthStep(step_id="s1", technique_id="1558.003", host="h", start=T0, end=T0)


def test_naive_datetime_rejected():
    with pytest.raises(ValidationError):
        GroundTruthStep(
            step_id="s1",
            technique_id="T1558.003",
            host="h",
            start=datetime(2026, 10, 25, 12, 0),
            end=T0,
        )
