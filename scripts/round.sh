#!/usr/bin/env bash
# round.sh — один раунд напів-живого демо HITL: (атака →) collect → analyze → recommend (interactive).
#
# Два режими:
#   * --attack <chain>  — запуск атаки через CLI (run-attack), БЕЗ Caldera UI; вікно й еталон пише сам.
#   * вікно <t0> <t1>   — атаку ти запустив сам (напр. у Caldera UI), скрипт лише збирає задане вікно.
# Імітує «атака → агент розслідував → ти вирішив» дискретними раундами (агент-демона немає).
# Dev-утиліта (поза замороженим src/); обгортка над `uv run adir`.
set -euo pipefail

usage() {
  cat <<'USAGE'
Використання:
  # ПОВНІСТЮ ЧЕРЕЗ CLI (атаку запускає сам, без Caldera UI):
  scripts/round.sh --attack <chain> <name> [analyzer] [-- collect flags]
      <chain>    kerberoasting | kerberoasting_rc4 | asrep | lsass_lateral

  # РУЧНЕ ВІКНО (атаку запустив сам, напр. у Caldera UI):
  scripts/round.sh <name> <win-start> <win-end> <scenario> [analyzer] [-- collect flags]
      <win-*>    UTC ISO (напр. 2026-12-01T14:00:00)
      <scenario> lsass_lateral | asrep | kerberoasting | kerberoasting_rc4 | dcsync | benign

  [analyzer]   hybrid (деф.) | agent | single_pass
  [-- ...]     решта прапорців іде в collect (напр. --allow-unsettled --allow-clock-skew)

Приклади:
  scripts/round.sh --attack lsass_lateral round1
  scripts/round.sh --attack asrep round2 agent -- --allow-unsettled
  scripts/round.sh round3 2026-12-01T14:00:00 2026-12-01T14:06:00 lsass_lateral

Нотатки:
  * hybrid потребує ~7 хв відстоювання алертів після атаки (collect попередить і зупиниться);
    для швидкого раунду бери agent/single_pass (не залежать від алертів) з -- --allow-unsettled.
  * назва раунду має бути НОВОЮ: знімок і висновки не перезаписуються.
  * --attack покриває 4 ланцюги; dcsync/benign — лише через ручне вікно.
USAGE
}

MODE="window"
if [ "${1:-}" = "--attack" ]; then MODE="attack"; shift; fi

if [ "$MODE" = "attack" ]; then
  [ "$#" -ge 2 ] || { usage; exit 1; }
  CHAIN="$1"; NAME="$2"; shift 2
else
  [ "$#" -ge 4 ] || { usage; exit 1; }
  NAME="$1"; T0="$2"; T1="$3"; SCENARIO="$4"; shift 4
fi

ANALYZER="hybrid"
if [ "$#" -gt 0 ] && [ "$1" != "--" ]; then ANALYZER="$1"; shift; fi
[ "${1:-}" = "--" ] && shift || true
EXTRA=("$@")

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
RUN="runs/$NAME"

echo "== Раунд '$NAME'  (аналізатор: $ANALYZER) =="

if [ "$MODE" = "attack" ]; then
  echo "-- run-attack $CHAIN (запуск атаки через Caldera, без UI) --"
  uv run adir run-attack "$CHAIN" "$RUN"
  echo "-- collect (вікно береться з маніфесту) --"
  uv run adir collect "$RUN" ${EXTRA[@]+"${EXTRA[@]}"}
else
  echo "-- collect вікна [$T0 .. $T1] --"
  uv run adir collect "$RUN" --win-start "$T0" --win-end "$T1" --scenario "$SCENARIO" \
    ${EXTRA[@]+"${EXTRA[@]}"}
fi

echo "-- analyze ($ANALYZER, 1 повтор) --"
uv run adir analyze "$RUN" --analyzer "$ANALYZER" --repeats 1

echo "-- recommend (interactive — відповідай y/n по кожній дії) --"
uv run adir recommend "$RUN" --analyzer "$ANALYZER" --operator interactive --repeat 1

echo "== Раунд '$NAME' завершено. Деталі: python3 scripts/show-snapshot.py $RUN =="
