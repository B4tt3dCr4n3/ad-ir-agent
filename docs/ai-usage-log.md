# Журнал використання ШІ

Інструмент: Claude Code (модель Claude Opus 5.5). Записи: дата — що згенеровано/відредаговано з ШІ.

- 2026-10-25 — план реалізації по компонентах; скелет репозиторію (`pyproject.toml`, структура `src/adir/`, заглушки модулів і CLI), контракти даних `schemas.py`, конфіги-заготовки в `config/`, `.env.example`, ADR 0001–0002, smoke-тести.
- 2026-10-25 — генератор синтетичних прогонів (`synthetic/generator.py`), evaluator: зіставлення (`evaluator/matching.py`) і метрики з агрегацією повторів (`evaluator/metrics.py`), `config/matching.yaml`, поле `target_host` в еталоні, ADR 0003, тести.
