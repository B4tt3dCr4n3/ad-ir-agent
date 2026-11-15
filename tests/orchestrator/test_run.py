from datetime import UTC, datetime

from adir.collector.snapshot import read_ground_truth, read_manifest
from adir.orchestrator.chains import Chain
from adir.orchestrator.run import _finished, run_chain


def test_finished_only_on_terminal_state():
    # Регресія: у проміжку між ability atomic-планувальника ланцюг має лише завершені
    # лінки (status>=0), але операція ще РАНІШЕ (state=running) — наступні кроки ще
    # не додані. _finished НЕ має повертати True, інакше еталон губить пізні кроки.
    mid_bucket = {
        "state": "running",
        "chain": [{"paw": "p1", "status": 0, "ability": {"ability_id": "a1"}}],
    }
    assert _finished(mid_bucket) is False
    assert _finished({"state": "finished", "chain": []}) is True


class FakeCaldera:
    """Імітує Caldera: adversary create/delete і операцію, що завершується за 1 polling."""

    def __init__(self):
        self.created_adv = None
        self.deleted_adv = None
        self._op = None

    def create_adversary(self, name, ability_ids, description=""):
        self.created_adv = ability_ids
        return {"adversary_id": "adv-1"}

    def delete_adversary(self, adversary_id):
        self.deleted_adv = adversary_id

    def create_operation(self, name, adversary_id, group="red", source_id=None):
        self._op = {
            "id": "op-1",
            "state": "running",
            "start": "2026-10-27 18:00:00",
            "host_group": [{"paw": "p1", "host": "srv01.lab"}],
            "chain": [
                {
                    "paw": "p1",
                    "status": -3,
                    "ability": {"ability_id": "a1", "technique_id": "T1558.003"},
                }
            ],
        }
        return self._op

    def link_exit_code(self, operation_id, link_id):
        return 0

    def get_operation(self, op_id):
        # на наступному опитуванні операція завершена й link успішний
        self._op = {
            **self._op,
            "state": "finished",
            "chain": [
                {
                    "paw": "p1",
                    "status": 0,
                    "finish": "2026-10-27 18:00:20",
                    "ability": {"ability_id": "a1", "technique_id": "T1558.003"},
                }
            ],
        }
        return self._op


def test_run_chain_writes_manifest_and_ground_truth(tmp_path):
    chain = Chain(name="kerb", steps=[{"ability_id": "a1", "account": "svc.x", "observable": True}])
    run_dir = tmp_path / "run-kerb"
    fake = FakeCaldera()
    res = run_chain(chain, run_dir, fake, snapshot="golden", sleep=lambda s: None)

    assert fake.created_adv == ["a1"] and fake.deleted_adv == "adv-1"  # adversary прибрано
    assert res.operation_id == "op-1"
    steps = read_ground_truth(run_dir)
    assert len(steps) == 1 and steps[0].technique_id == "T1558.003"
    assert steps[0].host == "srv01" and steps[0].account == "svc.x"
    m = read_manifest(run_dir)
    assert m.scenario == "kerb" and m.snapshot == "golden"
    assert m.tool_versions["operation_id"] == "op-1"
    # вікно з запасом навколо кроків
    assert m.window_start < datetime(2026, 10, 27, 18, 0, 0, tzinfo=UTC)
    assert m.window_end > datetime(2026, 10, 27, 18, 0, 20, tzinfo=UTC)
