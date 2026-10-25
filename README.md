# adir — AD Investigation & Response

Фреймворк порівняльної оцінки виявлення атак на Active Directory: правила SIEM (Elastic),
один прохід LLM і ШІ-агент-розслідувач проти відомого еталону з Caldera. Контекст і межі — `CLAUDE.md`, методологія — `docs/`.

## Встановлення

```bash
uv sync
cp .env.example .env   # заповнити ключі
uv run adir --help
```

## Тести

```bash
uv run pytest
uv run ruff check .
```

## Конвеєр

`run-attack` → `collect` (заморожений знімок у `runs/<id>/`) → `analyze` → `evaluate` → `report`.

Без лабораторії: `uv run adir collect runs/demo --synthetic dcsync` створює синтетичний прогін (сценарії: kerberoasting, asrep_roasting, lsass_psexec, dcsync, benign).
