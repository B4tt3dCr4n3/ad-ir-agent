from datetime import UTC, datetime

from adir.orchestrator.caldera import links_to_steps, paw_to_host
from adir.orchestrator.chains import Chain, load_chain

OP = {
    "start": "2026-10-27 18:00:00",
    "host_group": [
        {"paw": "fkmmad", "host": "hoth.galactic.empire"},
        {"paw": "hmkvmc", "host": "mustafar.galactic.empire"},
    ],
    "chain": [
        {
            "paw": "fkmmad",
            "status": 0,
            "finish": "2026-10-27 18:00:30",
            "ability": {
                "ability_id": "2f03",
                "technique_id": "T1558.003",
                "name": "Request tickets",
            },
        },
        {
            "paw": "hmkvmc",
            "status": 0,
            "finish": "2026-10-27T18:01:00Z",
            "ability": {"ability_id": "dcsy", "technique_id": "T1003.006", "name": "DCSync"},
        },
        {
            "paw": "fkmmad",
            "status": 1,
            "finish": "2026-10-27 18:02:00",  # невдалий — пропустити
            "ability": {"ability_id": "xxxx", "technique_id": "T1021.002", "name": "fail"},
        },
        {
            "paw": "fkmmad",
            "status": 0,
            "finish": "2026-10-27 18:03:00",  # без technique — пропустити
            "ability": {"ability_id": "yyyy", "technique_id": None, "name": "noop"},
        },
    ],
}


def test_paw_to_host_shortname():
    assert paw_to_host(OP) == {"fkmmad": "hoth", "hmkvmc": "mustafar"}


def test_links_to_steps_success_only_with_annotations():
    ann = {"dcsy": {"account": "adm.charlie", "target_host": "hoth", "observable": True}}
    steps = links_to_steps(OP, "run1", ann)
    # status 0 і 1 (виконані) включені; -3 (не виконано) і без technique — пропущені
    assert [s.technique_id for s in steps] == ["T1558.003", "T1003.006", "T1021.002"]
    k = steps[0]
    assert k.host == "hoth" and k.account is None and k.ability_id == "2f03"
    assert k.start == k.end == datetime(2026, 10, 27, 18, 0, 30, tzinfo=UTC)
    d = steps[1]
    assert d.host == "mustafar" and d.account == "adm.charlie" and d.target_host == "hoth"
    assert d.start == datetime(2026, 10, 27, 18, 1, 0, tzinfo=UTC)


def test_links_to_steps_empty_chain():
    assert links_to_steps({"chain": []}, "r") == []


def test_load_kerberoasting_chain_from_repo():
    c = load_chain("kerberoasting")
    assert c.name == "kerberoasting" and c.group == "red"
    assert c.ability_ids == ["2f03250355bb1403dcfac6808782a192"]
    assert c.annotations()["2f03250355bb1403dcfac6808782a192"]["observable"] is True


def test_chain_requires_steps():
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Chain(name="x", steps=[])


def test_both_kerberoasting_chains_load():
    from adir.orchestrator.chains import load_chain

    aes = load_chain("kerberoasting")
    rc4 = load_chain("kerberoasting_rc4")
    assert aes.ability_ids == ["2f03250355bb1403dcfac6808782a192"]
    assert rc4.ability_ids == ["5e3512c73a461c17ddcb1cc0bbdbeef9"]
    assert rc4.steps[0].observable is True
