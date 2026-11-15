"""Визначення ланцюгів атак (config/chains/*.yaml).

Ланцюг — упорядкований список кроків, кожен посилається на наявну Caldera
ability за ability_id. Анотації (account, target_host, observable) відомі з
параметризації лабораторії і йдуть в еталон; нової атакувальної логіки тут немає.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from adir.config import CONFIG_DIR


class ChainStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ability_id: str
    account: str | None = None  # актор; None -> береться з ідентичності агента (ADR 0016)
    target_host: str | None = None  # для віддалених технік (PsExec, DCSync)
    observable: bool = True  # False — крок без слідів у логах (офлайн-крекінг)
    # Передумови виконання (перевіряються за даними Caldera, не за телеметрією): крок без
    # них не потрапляє в еталон (ADR 0016).
    requires_elevated: bool = False  # напр. дамп lsass потребує адмін-прав
    requires_domain: bool = False  # напр. Kerberos-операції потребують доменної ідентичності
    note: str = ""


class Chain(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = ""
    group: str = "red"  # група агентів Caldera
    source_id: str | None = None  # Caldera fact source (факти лаби); None -> BASIC
    steps: list[ChainStep] = Field(min_length=1)

    @property
    def ability_ids(self) -> list[str]:
        return [s.ability_id for s in self.steps]

    def annotations(self) -> dict[str, dict]:
        """ability_id -> анотації для побудови еталону."""
        return {
            s.ability_id: {
                "account": s.account,
                "target_host": s.target_host,
                "observable": s.observable,
                "requires_elevated": s.requires_elevated,
                "requires_domain": s.requires_domain,
            }
            for s in self.steps
        }


def load_chain(name: str, config_dir: Path = CONFIG_DIR) -> Chain:
    path = config_dir / "chains" / f"{name}.yaml"
    if not path.exists():
        raise FileNotFoundError(f"ланцюг не знайдено: {path}")
    return Chain.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
