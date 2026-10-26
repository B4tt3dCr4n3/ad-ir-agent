# Журнал використання ШІ

Інструмент: Claude Code (модель Claude Opus 5.5). Записи: дата — що згенеровано/відредаговано з ШІ.

- 2026-10-25 — план реалізації по компонентах; скелет репозиторію (`pyproject.toml`, структура `src/adir/`, заглушки модулів і CLI), контракти даних `schemas.py`, конфіги-заготовки в `config/`, `.env.example`, ADR 0001–0002, smoke-тести.
- 2026-10-25 — генератор синтетичних прогонів (`synthetic/generator.py`), evaluator: зіставлення (`evaluator/matching.py`) і метрики з агрегацією повторів (`evaluator/metrics.py`), `config/matching.yaml`, поле `target_host` в еталоні, ADR 0003, тести.
- 2026-10-25 — collector: розкладка теки прогону (`collector/snapshot.py`), `FileSource`, фільтр подій `FilteredSource` + `EventFilterConfig`; `evaluator/evaluate.py` (metrics.json); CLI `collect --synthetic` і `evaluate`; сувора атрибуція хоста `source_host_accuracy`; ADR 0004, тести.
- 2026-10-25 — аналізатор `rules` (алерти -> Finding), реєстр аналізаторів, CLI `analyze`; інтерфейс `Analyzer` отримує лише джерело і вікно (без маніфесту), тести.
- 2026-10-25 — адаптер `llm/` (Anthropic через SDK, структурований вивід за схемою, облік токенів/моделі; `FakeLLM` для тестів); аналізатор `single_pass` (дані відокремлені від інструкцій, лише загальні описи ATT&CK у `attack_context.py`); реєстр `build_analyzer`; CLI `analyze --analyzer single_pass`; тести офлайн.
- 2026-10-25 — зафіксовано ANTHROPIC_MODEL=claude-sonnet-5-5; фікс схеми структурованого виводу (extra="forbid" → additionalProperties:false, вимога Anthropic API); наскрізна перевірка single_pass наживо.
- 2026-10-26 — аналізатор `agent`: ітеративний цикл tool calling (converse у llm-адаптері + FakeConverseLLM), read-only інструменти count_events/search_events/submit_findings над знімком, ліміт кроків, журнал кроків (rep NN.journal.json); спільний розбір висновків llm_output.py; наскрізна перевірка наживо. Нотатка: converse-режим адаптера покриває паралельні виклики інструментів.
- 2026-10-26 — HTML-звіт: evaluator/report.py + Jinja2-шаблон (самодостатній HTML, без CDN); CLI `report <прогони> --output`; зіставлення аналізаторів за прогонами й техніками, контраст прогалина/покрито, mean±std; тести рендера.
- 2026-10-26 — фіксація тижня 1: перевірено через Kibana API режим Elastic Defend (detect на активній політиці; prevent-політика осиротіла) і стан правил (1232/2162 увімкнено); експорт переліку увімкнених правил з версіями (docs/lab-rules-enabled.json); ADR 0006, оновлення lab-reference/methodology.
