"""Запуск ланцюга атак через Caldera і запис еталону.

Створює тимчасовий adversary з наявних ability_id ланцюга, запускає операцію,
очікує завершення, будує еталон з успішних link-ів і пише manifest+ground_truth
у теку прогону. adversary після прогону видаляється.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from adir.collector.snapshot import write_ground_truth, write_manifest
from adir.orchestrator.caldera import CalderaClient, _parse_time, links_to_steps
from adir.orchestrator.chains import Chain
from adir.schemas import GroundTruthStep, RunManifest

_DONE_STATES = {"finished", "out_of_time", "cleanup"}
WINDOW_PAD_SECONDS = 120  # запас на краях вікна, щоб фільтр мав дані з буфером


@dataclass(frozen=True)
class RunResult:
    run_id: str
    operation_id: str
    steps: list[GroundTruthStep]
    manifest: RunManifest


def _finished(operation: dict) -> bool:
    # Лише термінальний стан операції. Раніше був додатковий «chain без -3» евристик,
    # але з atomic-планувальником ланцюг будується поетапно: у проміжку між ability
    # (поточні лінки вже status>=0, наступні ще не додані) евристик давав передчасне
    # True → еталон губив пізніші кроки (напр. T1021.002 після T1003.001). auto_close
    # надійно виставляє state=finished, тож спираємось на нього (fallback — timeout).
    return operation.get("state") in _DONE_STATES


def run_chain(
    chain: Chain,
    run_dir: Path,
    client: CalderaClient,
    snapshot: str | None = None,
    poll_seconds: float = 5.0,
    timeout_seconds: float = 900.0,
    sleep=time.sleep,
) -> RunResult:
    run_id = run_dir.name
    adversary = client.create_adversary(
        name=f"adir-{chain.name}-{run_id}",
        ability_ids=chain.ability_ids,
        description=f"adir chain {chain.name} (тимчасовий)",
    )
    adversary_id = adversary["adversary_id"]
    try:
        op = client.create_operation(
            f"adir-{chain.name}-{run_id}", adversary_id, chain.group, chain.source_id
        )
        operation_id = op["id"]
        deadline = time.monotonic() + timeout_seconds
        while not _finished(op):
            if time.monotonic() > deadline:
                break
            sleep(poll_seconds)
            op = client.get_operation(operation_id)
    finally:
        client.delete_adversary(adversary_id)

    # exit_code потрібен лише для неоднозначних status>0 link-ів (виконано vs невдалий старт)
    exit_codes = {
        link["id"]: client.link_exit_code(operation_id, link["id"])
        for link in op.get("chain", [])
        if (link.get("status") or 0) > 0 and link.get("id")
    }
    steps = links_to_steps(op, run_id, chain.annotations(), exit_codes)
    start = _parse_time(op.get("start")) or datetime.now(UTC)
    ends = [s.end for s in steps] or [start]
    from datetime import timedelta

    window_start = start - timedelta(seconds=WINDOW_PAD_SECONDS)
    window_end = max(ends) + timedelta(seconds=WINDOW_PAD_SECONDS)
    manifest = RunManifest(
        run_id=run_id,
        scenario=chain.name,
        window_start=window_start,
        window_end=window_end,
        created_at=datetime.now(UTC),
        tool_versions={"source": "caldera", "operation_id": operation_id},
        snapshot=snapshot,
    )
    write_manifest(run_dir, manifest)
    write_ground_truth(run_dir, steps)
    return RunResult(run_id, operation_id, steps, manifest)
