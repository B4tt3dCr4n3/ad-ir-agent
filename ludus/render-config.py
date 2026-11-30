#!/usr/bin/env python3
"""Підставляє паролі лабораторії з .env у блупринт Ludus і друкує результат у stdout.

Використання (з кореня репозиторію):
    python3 ludus/render-config.py > /tmp/adelastic.yml
    ludus range config set -f /tmp/adelastic.yml && rm /tmp/adelastic.yml

Замінюються лише плейсхолдери виду ${NAME} (NAME — великі літери й підкреслення);
решта тексту, зокрема $schema і шаблони Ansible {{ ... }}, лишається без змін.
Відрендерений файл містить паролі — не комітити.
"""
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BLUEPRINT = ROOT / "ludus" / "ad-elastic-caldera.yml"
PLACEHOLDER = re.compile(r"\$\{([A-Z_]+)\}")


def read_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def main() -> int:
    env_file = ROOT / ".env"
    values = read_env(env_file) if env_file.exists() else {}
    values = {**values, **{k: v for k, v in os.environ.items() if k not in values}}
    text = BLUEPRINT.read_text(encoding="utf-8")
    missing = sorted({n for n in PLACEHOLDER.findall(text) if not values.get(n)})
    if missing:
        print("У .env не задано: " + ", ".join(missing), file=sys.stderr)
        return 1
    sys.stdout.write(PLACEHOLDER.sub(lambda m: values[m.group(1)], text))
    return 0


if __name__ == "__main__":
    sys.exit(main())
