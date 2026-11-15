from datetime import UTC, datetime

from adir.orchestrator.caldera import links_to_steps, paw_to_host, paw_to_identity
from adir.orchestrator.chains import Chain, load_chain


def _link(paw, ability_id, technique, status, link_id, finish="2026-10-27 18:00:30"):
    return {
        "paw": paw,
        "id": link_id,
        "status": status,
        "finish": finish,
        "ability": {"ability_id": ability_id, "technique_id": technique, "name": ability_id},
    }


OP = {
    "start": "2026-10-27 18:00:00",
    "host_group": [
        {
            "paw": "dc",
            "host": "hoth.galactic.empire",
            "username": r"NT AUTHORITY\SYSTEM",
            "privilege": "Elevated",
        },
        {
            "paw": "mbr",
            "host": "mustafar.galactic.empire",
            "username": r"galactic\domainuser",
            "privilege": "User",
        },
        {
            "paw": "loc",
            "host": "tatooine.galactic.empire",
            "username": r"TATOOINE\localuser",
            "privilege": "Elevated",
        },
    ],
    "chain": [
        _link("dc", "2f03", "T1558.003", 0, "L1"),  # ok
        _link("mbr", "dcsy", "T1003.006", 0, "L2", finish="2026-10-27T18:01:00Z"),  # ok (annot.)
        _link("dc", "noisy", "T1021.002", 1, "L3"),  # status 1, exit 0 -> ok
        _link("loc", "failstart", "T1003.001", 1, "L4"),  # status 1, exit -1 -> drop
        _link("dc", "notrun", "T1569.002", -3, "L5"),  # не виконано -> drop
        _link("dc", "noop", None, 0, "L6"),  # без technique -> drop
    ],
}
EXITS = {"L3": 0, "L4": -1}


def test_paw_to_host_and_identity():
    assert paw_to_host(OP) == {"dc": "hoth", "mbr": "mustafar", "loc": "tatooine"}
    assert paw_to_identity(OP)["mbr"] == {"username": r"galactic\domainuser", "privilege": "User"}


def test_links_to_steps_execution_and_account_fallback():
    ann = {"dcsy": {"account": "adm.charlie", "target_host": "hoth", "observable": True}}
    steps = links_to_steps(OP, "run1", ann, EXITS)
    # ok: status 0; status 1 з exit 0. Пропущені: exit<0, status<0, без technique.
    assert [s.technique_id for s in steps] == ["T1558.003", "T1003.006", "T1021.002"]
    k = steps[0]
    assert k.host == "hoth" and k.ability_id == "2f03"
    assert k.account == "SYSTEM"  # account=null -> ідентичність агента (NT AUTHORITY\SYSTEM)
    assert k.start == k.end == datetime(2026, 10, 27, 18, 0, 30, tzinfo=UTC)
    d = steps[1]
    assert d.account == "adm.charlie" and d.target_host == "hoth"  # анотація має пріоритет


def test_status1_without_exit_code_is_dropped():
    # без exit_codes лишаються лише status 0; status 1 (noisy) не підтверджено -> пропущено
    steps = links_to_steps(OP, "r", {}, exit_codes={})
    assert [s.technique_id for s in steps] == ["T1558.003", "T1003.006"]
    assert all(s.ability_id != "noisy" for s in steps)


def test_requires_elevated_precondition():
    op = {
        "host_group": [{"paw": "p", "host": "mustafar", "username": r"g\u", "privilege": "User"}],
        "chain": [_link("p", "dump", "T1003.001", 0, "L1")],
    }
    ann = {"dump": {"requires_elevated": True}}
    assert links_to_steps(op, "r", ann) == []  # агент без адмін-прав -> крок не виконано
    assert len(links_to_steps(op, "r", {})) == 1  # без вимоги — включено


def test_requires_domain_precondition():
    op = {
        "host_group": [
            {
                "paw": "d",
                "host": "mustafar",
                "username": r"galactic\domainuser",
                "privilege": "User",
            },
            {
                "paw": "l",
                "host": "tatooine",
                "username": r"TATOOINE\localuser",
                "privilege": "Elevated",
            },
        ],
        "chain": [
            _link("d", "kerb", "T1558.003", 0, "L1"),
            _link("l", "kerb", "T1558.003", 0, "L2"),
        ],
    }
    ann = {"kerb": {"requires_domain": True}}
    steps = links_to_steps(op, "r", ann)
    # доменний акаунт проходить, локальний (домен == ім'я хоста) — ні
    assert [s.host for s in steps] == ["mustafar"]
    assert steps[0].account == "domainuser"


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
