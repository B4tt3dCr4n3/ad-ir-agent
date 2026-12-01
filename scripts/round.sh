#!/usr/bin/env bash
# round.sh — один раунд напів-живого демо HITL: collect -> analyze -> recommend (interactive).
#
# Імітує «атака -> агент розслідував -> ти вирішив» дискретними раундами на знімку одного вікна.
# Dev-утиліта (поза замороженим src/); лише обгортка над `uv run adir`.
set -euo pipefail

usage() {
  cat <<'USAGE'
Використання:
  scripts/round.sh <name> <win-start> <win-end> <scenario> [analyzer] [-- extra collect flags]

  <name>       тека прогону -> runs/<name>; бери НОВУ назву на кожен раунд
  <win-start>  початок вікна, UTC ISO (напр. 2026-12-01T14:00:00)
  <win-end>    кінець вікна, UTC ISO
  <scenario>   lsass_lateral | asrep | kerberoasting | kerberoasting_rc4 | dcsync | benign
  [analyzer]   hybrid (деф.) | agent | single_pass
  [-- ...]     решта прапорців іде в collect (напр. --allow-unsettled --allow-clock-skew)

Приклади:
  scripts/round.sh round1 2026-12-01T14:00:00 2026-12-01T14:06:00 lsass_lateral
  scripts/round.sh round2 2026-12-01T14:20:00 2026-12-01T14:24:00 asrep agent -- --allow-unsettled

Нотатки:
  * hybrid потребує відстоювання алертів (~7 хв після атаки); для швидшого раунду бери agent/
    single_pass (не залежать від алертів) з collect-прапорцем --allow-unsettled.
  * назва раунду має бути новою: знімок і висновки не перезаписуються.
USAGE
}

if [ "$#" -lt 4 ]; then usage; exit 1; fi

NAME="$1"; T0="$2"; T1="$3"; SCENARIO="$4"; shift 4
ANALYZER="hybrid"
if [ "$#" -gt 0 ] && [ "$1" != "--" ]; then ANALYZER="$1"; shift; fi
if [ "${1:-}" = "--" ]; then shift; fi
EXTRA=("$@")

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
RUN="runs/$NAME"

echo "== Раунд '$NAME'  (аналізатор: $ANALYZER, сценарій: $SCENARIO) =="

echo "-- 1/3 collect вікна [$T0 .. $T1] --"
uv run adir collect "$RUN" --win-start "$T0" --win-end "$T1" --scenario "$SCENARIO" \
  ${EXTRA[@]+"${EXTRA[@]}"}

echo "-- 2/3 analyze ($ANALYZER, 1 повтор) --"
uv run adir analyze "$RUN" --analyzer "$ANALYZER" --repeats 1

echo "-- 3/3 recommend (interactive — відповідай y/n по кожній дії) --"
uv run adir recommend "$RUN" --analyzer "$ANALYZER" --operator interactive --repeat 1

echo "== Раунд '$NAME' завершено. Деталі: python3 scripts/show-snapshot.py $RUN =="
