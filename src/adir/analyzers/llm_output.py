"""Спільний розбір висновків від LLM у Finding (для single_pass і agent)."""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field

from adir.schemas import Finding


class RawFinding(BaseModel):
    # extra="forbid" -> у JSON-схемі additionalProperties:false (вимога Anthropic API)
    model_config = ConfigDict(extra="forbid")

    technique_id: str
    timestamp: str
    host: str | None = None
    account: str | None = None
    summary: str = ""
    evidence_event_ids: list[str] = Field(default_factory=list)


class FindingsOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[RawFinding] = Field(default_factory=list)


def _parse_timestamp(value: str) -> datetime | None:
    try:
        ts = datetime.fromisoformat(value)
    except (ValueError, TypeError):
        return None
    return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts


def to_findings(analyzer: str, raws: list[RawFinding]) -> list[Finding]:
    """Перетворити сирі висновки в Finding; невалідні техніки/час пропустити."""
    findings = []
    for raw in raws:
        ts = _parse_timestamp(raw.timestamp)
        if ts is None:
            continue
        try:
            findings.append(
                Finding(
                    analyzer=analyzer,
                    technique_id=raw.technique_id,
                    timestamp=ts,
                    host=raw.host,
                    account=raw.account,
                    summary=raw.summary,
                    evidence_event_ids=raw.evidence_event_ids,
                )
            )
        except ValueError:
            continue
    return findings
