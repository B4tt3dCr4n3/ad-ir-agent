"""Завантаження конфігів з config/ і секретів з .env."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv

CONFIG_DIR = Path(__file__).resolve().parents[2] / "config"


def load_yaml(name: str, config_dir: Path = CONFIG_DIR) -> dict[str, Any]:
    """Прочитати config/<name>.yaml."""
    with (config_dir / f"{name}.yaml").open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def env(key: str) -> str:
    """Значення з оточення / .env; порожнє або відсутнє — помилка."""
    load_dotenv()
    value = os.environ.get(key, "")
    if not value:
        raise RuntimeError(f"{key} не задано (див. .env.example)")
    return value
