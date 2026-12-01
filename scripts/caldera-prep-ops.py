#!/usr/bin/env python3
"""Підготовка Caldera-операцій під ручне тестування: видалити старі adir-* і створити
свіжий generic-набір у стані **paused** (нічого не виконується, поки оператор не натисне Run).

Dev-утиліта (поза замороженим src/). Читає CALDERA_URL/CALDERA_API_KEY/CALDERA_VERIFY_CERTS із .env;
ключ ніде не друкується. Ідентифікатори адверсарі/джерел/планувальника резолвляться за НАЗВАМИ.

    python3 scripts/caldera-prep-ops.py              # видалити adir-* і створити набір paused
    python3 scripts/caldera-prep-ops.py --delete     # лише видалити всі adir-* операції
    python3 scripts/caldera-prep-ops.py --keep       # створити відсутні, не видаляючи наявні
    python3 scripts/caldera-prep-ops.py --fix-agents # лише полагодити untrusted-агентів (без операцій)
    python3 scripts/caldera-prep-ops.py --fix-agents --ops   # полагодити агентів І підготувати операції

--fix-agents лікує відомий quirk: після power/resume окремі агенти залипають trusted=false, і PATCH
не тримається. Скрипт ВИДАЛЯЄ untrusted-агентів — sandcat (scheduled task) перереєструється за секунди
вже довіреним. Нетрастований агент в операції не виконує кроки.
"""
from __future__ import annotations

import json
import ssl
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# (назва операції, назва адверсарі, назва fact-джерела)
PLAN = [
    ("adir-kerberoasting",     "ADIR: Kerberoasting (T1558.003)",                        "basic"),
    ("adir-kerberoasting-rc4", "ADIR: Kerberoasting RC4 (T1558.003)",                    "basic"),
    ("adir-asrep",             "ADIR: AS-REP Roasting (T1558.004)",                      "basic"),
    ("adir-dcsync",            "ADIR: DCSync (T1003.006)",                               "adir-lab"),
    ("adir-lsass-lateral",     "ADIR: LSASS dump -> SMB lateral (T1003.001/T1021.002)",  "adir-lab"),
]


def load_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s and not s.startswith("#") and "=" in s:
            k, v = s.split("=", 1)
            env[k.strip()] = v.strip().strip("'\"")
    return env


def main(argv: list[str]) -> int:
    args = set(argv)
    do_fix = "--fix-agents" in args
    # --fix-agents сам по собі операцій не чіпає; щоб і те, й те — додай --ops (або --delete/--keep)
    want_ops = (not do_fix) or bool(args & {"--delete", "--keep", "--ops"})
    do_delete = want_ops and "--keep" not in args
    do_create = want_ops and "--delete" not in args

    env = load_env()
    url = env.get("CALDERA_URL", "").rstrip("/")
    key = env.get("CALDERA_API_KEY", "")
    if not url or not key:
        print("CALDERA_URL / CALDERA_API_KEY не задано у .env", file=sys.stderr)
        return 1
    ctx = ssl.create_default_context()
    if env.get("CALDERA_VERIFY_CERTS", "true").lower() == "false":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    def api(method: str, path: str, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(f"{url}/api/v2/{path}", data=data, method=method,
                                     headers={"KEY": key, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
            raw = r.read()
            return json.loads(raw) if raw else {}

    # резолв id за назвами
    planners = {p["name"]: p["id"] for p in api("GET", "planners")}
    sources = {s["name"]: s["id"] for s in api("GET", "sources")}
    advs = {a["name"]: a["adversary_id"] for a in api("GET", "adversaries")}
    planner_id = planners.get("atomic")
    if planner_id is None:
        print("Немає планувальника 'atomic'", file=sys.stderr)
        return 1

    def source_id(name: str) -> str | None:
        if name in sources:
            return sources[name]
        # adir-lab може мати суфікс; беремо перший, що містить назву
        for n, sid in sources.items():
            if name in n:
                return sid
        return None

    # 0. полагодити untrusted-агентів: видалити їх -> sandcat перереєструється довіреним
    if do_fix:
        untrusted = [a for a in api("GET", "agents") if not a.get("trusted")]
        print(f"Untrusted-агентів: {len(untrusted)}")
        for a in untrusted:
            try:
                api("DELETE", f"agents/{a['paw']}")
                print(f"  - видалено {a.get('host',''):<12} ({a['paw']}) — чекаю перереєстрації")
            except Exception as e:
                print(f"  ! {a.get('host','')}: {e}")
        if untrusted:
            time.sleep(25)
            print("  стан після:")
            for a in sorted(api("GET", "agents"), key=lambda x: x.get("host", "")):
                print(f"    {a.get('host',''):<12} trusted={a.get('trusted')}")
        print()

    # 1. видалити наявні adir-* операції
    if do_delete:
        ops = api("GET", "operations")
        victims = [o for o in ops if str(o.get("name", "")).startswith("adir-")]
        print(f"Видаляю adir-* операцій: {len(victims)}")
        for o in victims:
            try:
                api("DELETE", f"operations/{o['id']}")
                print(f"  - {o.get('name','')}  ({o.get('state','')})")
            except Exception as e:
                print(f"  ! {o.get('name','')}: {e}")

    # 2. створити свіжий generic-набір paused
    if do_create:
        existing = {o["name"] for o in api("GET", "operations")}
        print("Створюю paused-операції (не виконуються до Run):")
        for op_name, adv_name, src_name in PLAN:
            if op_name in existing:
                print(f"  = {op_name:<22} вже є — пропуск")
                continue
            aid = advs.get(adv_name)
            sid = source_id(src_name)
            if aid is None:
                print(f"  ! {op_name:<22} нема адверсарі {adv_name!r} — пропуск")
                continue
            if sid is None:
                print(f"  ! {op_name:<22} нема джерела {src_name!r} — пропуск")
                continue
            body = {
                "name": op_name,
                "adversary": {"adversary_id": aid},
                "planner": {"id": planner_id},
                "source": {"id": sid},
                "group": "red",
                "auto_close": False,
                "state": "paused",
                "obfuscator": "plain-text",
                "visibility": 51,
            }
            res = api("POST", "operations", body)
            hg = len(res.get("host_group", []) or [])
            print(f"  + {op_name:<22} state={res.get('state','?'):<7} хостів={hg} id={str(res.get('id',''))[:8]}")

    print("\nПоточні операції:")
    for o in api("GET", "operations"):
        print(f"  {o.get('name',''):<22} {o.get('state','')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
