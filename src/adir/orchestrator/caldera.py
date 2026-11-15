"""Клієнт MITRE Caldera REST API v2 і розбір результатів операції в еталон.

Межі (CLAUDE.md): атаки виконуються ЛИШЕ готовими abilities Caldera/Atomic.
Оркестратор не створює нових атакувальних abilities — він лише складає adversary
з наявних ability_id і читає результати. Клієнт httpx імпортується ліниво.

Схеми звірені з реальним сервером лабораторії (Caldera 5.3.0, API v2).
"""

from __future__ import annotations

import base64
import json
import os
from datetime import UTC, datetime
from typing import Any

from dotenv import load_dotenv

from adir.schemas import GroundTruthStep

ATOMIC_PLANNER = "aaa7c857-37a0-4c4a-85f7-4e9f7f30e31a"
BASIC_SOURCE = "ed32b9c3-9593-4c33-b0db-e2007315096b"


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    v = value.replace("Z", "+00:00")
    try:
        ts = datetime.fromisoformat(v)
    except ValueError:
        try:
            ts = datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
    return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts


def paw_to_host(operation: dict) -> dict[str, str]:
    """paw агента -> коротке ім'я хоста (з host_group операції)."""
    hosts = {}
    for agent in operation.get("host_group", []):
        host = (agent.get("host") or "").split(".", 1)[0]
        hosts[agent.get("paw")] = host
    return hosts


def paw_to_identity(operation: dict) -> dict[str, dict]:
    """paw агента -> {username, privilege} (з host_group операції)."""
    return {
        a.get("paw"): {"username": a.get("username"), "privilege": a.get("privilege")}
        for a in operation.get("host_group", [])
    }


def _account_name(username: str | None) -> str | None:
    """DOMAIN\\user -> user; NT AUTHORITY\\SYSTEM -> SYSTEM."""
    if not username:
        return None
    return username.rsplit("\\", 1)[-1]


def _is_domain_identity(username: str | None, host: str) -> bool:
    """Доменна ідентичність (а не локальний акаунт машини).

    SYSTEM/NT AUTHORITY на domain-joined хості діє в мережі як машинний (доменний)
    акаунт. Локальний акаунт має домен, що збігається з іменем хоста.
    """
    if not username:
        return False
    domain = username.split("\\", 1)[0] if "\\" in username else ""
    if domain.upper() == "NT AUTHORITY":
        return True
    return bool(domain) and domain.casefold() != host.split(".", 1)[0].casefold()


def _preconditions_met(ann: dict, identity: dict, host: str) -> bool:
    """Чи має агент передумови, потрібні abilty (привілеї/доменність)."""
    if ann.get("requires_elevated") and identity.get("privilege") != "Elevated":
        return False
    if ann.get("requires_domain") and not _is_domain_identity(identity.get("username"), host):
        return False
    return True


def _executed(status: int | None, exit_code: int | None) -> bool:
    """Чи крок реально виконався (за даними Caldera, не за телеметрією).

    status 0 — успіх. status >0 — виконано лише якщо процес завершився (exit_code
    не вказує на невдалий старт, напр. PSH-Kerberoasting лишає status=1 через stderr
    при exit_code 0). Негативні стани й невдалий старт (fork/exec) не йдуть у еталон.
    """
    if status is None or status < 0:
        return False
    if status == 0:
        return True
    return exit_code is not None and exit_code >= 0


def links_to_steps(
    operation: dict,
    run_id: str,
    annotations: dict[str, dict] | None = None,
    exit_codes: dict[str, int | None] | None = None,
) -> list[GroundTruthStep]:
    """Виконані link-и операції -> кроки еталону (ADR 0016).

    annotations: ability_id -> {account?, target_host?, observable?, requires_elevated?,
    requires_domain?}. account=None -> актор береться з ідентичності агента Caldera.
    exit_codes: link id -> exit_code (для перевірки status>0); потрібен лише для них.
    Крок іде в еталон, лише якщо він виконався і агент мав передумови ability.
    """
    annotations = annotations or {}
    exit_codes = exit_codes or {}
    hosts = paw_to_host(operation)
    identities = paw_to_identity(operation)
    steps = []
    for i, link in enumerate(operation.get("chain", []), start=1):
        ability = link.get("ability", {})
        technique = ability.get("technique_id")
        if not technique:
            continue
        if not _executed(link.get("status"), exit_codes.get(link.get("id"))):
            continue
        ann = annotations.get(ability.get("ability_id"), {})
        host = hosts.get(link.get("paw")) or (link.get("host") or "").split(".", 1)[0]
        identity = identities.get(link.get("paw"), {})
        if not _preconditions_met(ann, identity, host):
            continue
        finish = _parse_time(link.get("finish")) or _parse_time(operation.get("start"))
        if finish is None:
            continue
        steps.append(
            GroundTruthStep(
                step_id=f"{run_id}-step{i}",
                technique_id=technique,
                host=host,
                account=ann.get("account") or _account_name(identity.get("username")),
                target_host=ann.get("target_host"),
                start=finish,
                end=finish,
                observable=ann.get("observable", True),
                source="caldera",
                ability_id=ability.get("ability_id"),
            )
        )
    return steps


class CalderaClient:
    def __init__(self, url: str, api_key: str, verify: bool = True) -> None:
        self._url = url.rstrip("/")
        self._key = api_key
        self._verify = verify

    @classmethod
    def from_env(cls) -> CalderaClient:
        load_dotenv()
        url = os.environ.get("CALDERA_URL", "")
        key = os.environ.get("CALDERA_API_KEY", "")
        if not url or not key:
            raise RuntimeError("CALDERA_URL / CALDERA_API_KEY не задано (див. .env.example)")
        verify = os.environ.get("CALDERA_VERIFY_CERTS", "true").lower() != "false"
        return cls(url, key, verify)

    def _client(self):
        import httpx

        return httpx.Client(
            base_url=f"{self._url}/api/v2",
            headers={"KEY": self._key, "Content-Type": "application/json"},
            verify=self._verify,
            timeout=60,
        )

    def _request(self, method: str, path: str, **kw) -> Any:
        with self._client() as c:
            resp = c.request(method, path, **kw)
            resp.raise_for_status()
            return resp.json() if resp.content else None

    def abilities(self) -> list[dict]:
        return self._request("GET", "/abilities")

    def agents(self) -> list[dict]:
        return self._request("GET", "/agents")

    def create_adversary(self, name: str, ability_ids: list[str], description: str = "") -> dict:
        body = {"name": name, "description": description, "atomic_ordering": ability_ids}
        return self._request("POST", "/adversaries", json=body)

    def delete_adversary(self, adversary_id: str) -> None:
        self._request("DELETE", f"/adversaries/{adversary_id}")

    def create_operation(
        self, name: str, adversary_id: str, group: str = "red", source_id: str | None = None
    ) -> dict:
        body = {
            "name": name,
            "adversary": {"adversary_id": adversary_id},
            "planner": {"id": ATOMIC_PLANNER},
            "source": {"id": source_id or BASIC_SOURCE},
            "group": group,
            "auto_close": True,
            "state": "running",
            "obfuscator": "plain-text",
            "visibility": 51,
        }
        return self._request("POST", "/operations", json=body)

    def get_operation(self, operation_id: str) -> dict:
        return self._request("GET", f"/operations/{operation_id}")

    def link_exit_code(self, operation_id: str, link_id: str) -> int | None:
        """exit_code процесу link-а (з result); None — недоступний/не розпарсився."""
        try:
            result = self._request("GET", f"/operations/{operation_id}/links/{link_id}/result")
            blob = (result or {}).get("result")
            if not blob:
                return None
            exit_code = json.loads(base64.b64decode(blob)).get("exit_code")
            return int(exit_code) if exit_code is not None else None
        except Exception:
            return None
