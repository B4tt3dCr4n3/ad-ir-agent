"""Розкладка теки прогону runs/<run_id>/ і читання/запис її файлів.

    manifest.json, ground_truth.json      — orchestrator (або синтетика)
    events.ndjson, alerts.ndjson          — collect; заморожений знімок
    findings/<analyzer>/repNN.json        — analyze, по файлу на повтор
    metrics.json                          — evaluate

Файли знімка й маніфест створюються ексклюзивно (режим "x"): заморожений знімок
не можна випадково перезаписати (docs/decisions/0001-frozen-event-snapshot.md).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path
from typing import TypeVar

from pydantic import BaseModel, TypeAdapter

from adir.schemas import Alert, Event, Finding, GroundTruthStep, Recommendation, RunManifest

MANIFEST = "manifest.json"
GROUND_TRUTH = "ground_truth.json"
EVENTS = "events.ndjson"
ALERTS = "alerts.ndjson"
FINDINGS_DIR = "findings"
METRICS = "metrics.json"

_ANALYZER_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_REPEAT_RE = re.compile(r"^rep(\d+)\.json$")
_RECOMMENDATIONS_RE = re.compile(r"^rep(\d+)\.recommendations\.json$")

_steps = TypeAdapter(list[GroundTruthStep])
_findings = TypeAdapter(list[Finding])
_recommendations = TypeAdapter(list[Recommendation])

M = TypeVar("M", bound=BaseModel)


def _write_new(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as fh:
        fh.write(text)


def _write_ndjson(path: Path, items: Iterable[BaseModel]) -> None:
    _write_new(path, "".join(item.model_dump_json() + "\n" for item in items))


def read_ndjson(path: Path, model: type[M]) -> list[M]:
    with path.open(encoding="utf-8") as fh:
        return [model.model_validate_json(line) for line in fh if line.strip()]


def write_manifest(run_dir: Path, manifest: RunManifest) -> None:
    _write_new(run_dir / MANIFEST, manifest.model_dump_json(indent=2))


def read_manifest(run_dir: Path) -> RunManifest:
    return RunManifest.model_validate_json((run_dir / MANIFEST).read_text(encoding="utf-8"))


def write_ground_truth(run_dir: Path, steps: list[GroundTruthStep]) -> None:
    _write_new(run_dir / GROUND_TRUTH, _steps.dump_json(steps, indent=2).decode())


def read_ground_truth(run_dir: Path) -> list[GroundTruthStep]:
    return _steps.validate_json((run_dir / GROUND_TRUTH).read_bytes())


def write_snapshot(run_dir: Path, events: Iterable[Event], alerts: Iterable[Alert]) -> None:
    """Записати заморожений знімок; FileExistsError, якщо він уже є."""
    for name in (EVENTS, ALERTS):
        if (run_dir / name).exists():
            raise FileExistsError(f"знімок уже існує: {run_dir / name}")
    _write_ndjson(run_dir / EVENTS, events)
    _write_ndjson(run_dir / ALERTS, alerts)


def write_findings(run_dir: Path, analyzer: str, repeat: int, findings: list[Finding]) -> Path:
    if not _ANALYZER_RE.match(analyzer):
        raise ValueError(f"некоректна назва аналізатора: {analyzer!r}")
    path = run_dir / FINDINGS_DIR / analyzer / f"rep{repeat:02d}.json"
    _write_new(path, _findings.dump_json(findings, indent=2).decode())
    return path


def write_journal(run_dir: Path, analyzer: str, repeat: int, journal: list[dict]) -> Path:
    """Журнал кроків агента поруч із висновками повтору (діагностичний артефакт)."""
    if not _ANALYZER_RE.match(analyzer):
        raise ValueError(f"некоректна назва аналізатора: {analyzer!r}")
    path = run_dir / FINDINGS_DIR / analyzer / f"rep{repeat:02d}.journal.json"
    _write_new(path, json.dumps(journal, indent=2, ensure_ascii=False))
    return path


def write_recommendations(
    run_dir: Path, analyzer: str, repeat: int, recommendations: list[Recommendation]
) -> Path:
    """Рекомендації стримування поруч із висновками повтору, що їх породили."""
    if not _ANALYZER_RE.match(analyzer):
        raise ValueError(f"некоректна назва аналізатора: {analyzer!r}")
    path = run_dir / FINDINGS_DIR / analyzer / f"rep{repeat:02d}.recommendations.json"
    _write_new(path, _recommendations.dump_json(recommendations, indent=2).decode())
    return path


def _read_reps(run_dir: Path, pattern: re.Pattern, adapter: TypeAdapter):
    """analyzer -> список значень кожного повтору (у порядку номера повтору)."""
    root = run_dir / FINDINGS_DIR
    if not root.is_dir():
        return {}
    result = {}
    for analyzer_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        reps = sorted(
            (int(m.group(1)), p) for p in analyzer_dir.iterdir() if (m := pattern.match(p.name))
        )
        if reps:
            result[analyzer_dir.name] = [adapter.validate_json(p.read_bytes()) for _, p in reps]
    return result


def read_findings(run_dir: Path) -> dict[str, list[list[Finding]]]:
    """analyzer -> висновки кожного повтору (у порядку номера повтору)."""
    return _read_reps(run_dir, _REPEAT_RE, _findings)


def read_recommendations(run_dir: Path) -> dict[str, list[list[Recommendation]]]:
    """analyzer -> рекомендації кожного повтору (у порядку номера повтору)."""
    return _read_reps(run_dir, _RECOMMENDATIONS_RE, _recommendations)
