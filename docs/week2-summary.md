# Тиждень 2 — зведений статус (вихідний матеріал для звіту)

> Фактаж для написання звіту. Академічний текст — в окремому проєкті; тут лише факти й рішення. Деталі — у `docs/` за посиланнями. Роботи 2026-10-29/30; фіналізовано 2026-10-31.

> **ПРИМІТКА (тиждень 5):** прогін Kerberoasting тут — **ПІЛОТНИЙ** (валідація наскрізного конвеєра); фінальні числа — у `week5-summary.md` (чистий v3-набір, N=5, з урахуванням new-terms-фіксу ADR 0022). Запис тижня 2 — фактичний журнал, не переписується.

## Мета тижня 2

Підготувати готові до ручного запуску симуляції атак у Caldera (adversary-профілі
під техніки scope) і валідувати наскрізний детекційний конвеєр на перебудованій
лабі (ADR 0011). MVP-код (collector/analyzers/evaluator/orchestrator) написано
наперед ще в тижні 1, тож тиждень 2 — це експериментальний запуск і загартовування.

## Готові симуляції в Caldera (для ручного запуску)

Чотири adversary-профілі «ADIR:» створено через Caldera API (композиція **наявних**
abilities, нової атакувальної логіки не додано). Визначення — у репо:
`config/caldera-adversaries/adir-profiles.json` (для відтворюваності/повторного
імпорту). Запуск: Caldera UI → Operations → Create → Adversary «ADIR: …» → Group
`red` → planner `atomic` → Start.

| Профіль | ATT&CK | Abilities | Контраст |
|---|---|---|---|
| ADIR: Kerberoasting | T1558.003 | setspn enum → Request All Tickets (PowerShell) | очікувано слабке |
| ADIR: AS-REP Roasting | T1558.004 | PowerView Get-DomainUser → **in-memory** PowerSharpPack `Invoke-Rubeus asreproast` | очікувано слабке |
| ADIR: LSASS → SMB lateral | T1003.001 / T1021.002 | comsvcs.dll LSASS dump → Net use → Copy sandcat (SMB) | очікувано сильне |
| ADIR: DCSync | T1003.006 | DCSync (Active Directory) | очікувано сильне |

**Rubeus — лише in-memory.** І AS-REP профіль, і ланцюг `kerberoasting_rc4` тягнуть
Rubeus рефлексивно через WinPwn/PowerSharpPack (`Invoke-Rubeus.ps1`), **без бінарника
на диску**. Залежність: егрес на `raw.githubusercontent.com` (перевірено наживо з
агента — HTTP 200). Для Kerberoasting Rubeus не потрібен: ability «Request All
Tickets via PowerShell» сама дає RC4.

**Застереження персистентності:** профілі створені через API (`plugin:""`) — можуть
зникнути після жорсткого power-off Caldera; відтворюються скриптом із маніфесту за
секунди (додано в чеклист підйому).

## Готові operations + fact source + передумови covered-ланцюгів

Крім adversary-профілів, у Caldera підготовлено **operations** (по одній на профіль,
стан `paused`, group `red`, planner `atomic`) — у UI видно в Operations, запуск одним
Resume без авто-старту. Як і профілі, вони API-створені й відтворюються скриптом із
маніфесту (чеклист підйому).

Передумови covered-ланцюгів:

- **Аудит `4662` (Directory Service Access)** увімкнено на обох DC (Success+Failure) —
  передумова детекту DCSync.
- **Fact source `adir-lab`** (Caldera): `remote.host.fqdn/ip` = mustafar, `domain.user.*`
  = GALACTIC\darth.vader. **LSASS→SMB-lateral** переведено на fact-driven stockpile-abilities
  (`Net use`, `Copy 54ndc47 SMB`), операція прив'язана до `adir-lab` → one-click.
- **DCSync — межа CLAUDE.md.** Профіль готовий, 4662 увімкнено, але виконавчий інструмент
  **стейджить оператор**: stockpile-ability викликає `mimikatz.exe` (без bundled-payload).
  Спроба зробити in-memory `Invoke-Mimikatz`-ability **заблокована** політикою (авторування
  offensive-коду, що тягне mimikatz) — і це узгоджено з проєктним принципом: фреймворк
  **оркеструє й детектить**, але не постачає робочий credential-dumping інструмент. Технічно
  raw `Invoke-Mimikatz` до того ж ненадійний (AMSI/Defender сигнатури), тож шлях свідомо не
  обрано. DSInternals-ability теж не one-click (обрізана команда + потрібен модуль).

Підсумок готовності: **3 з 4 ланцюгів повністю one-click** (Kerberoasting, AS-REP,
LSASS→SMB-lateral); DCSync — профіль + детект готові, виконавчий інструмент за оператором.

## Валідований прогін Kerberoasting (наскрізно)

Операцію створено через оркестратор (`run-attack kerberoasting`, ADR 0009); вона ж
видима в Caldera UI, еталон записано.

- **Симуляція коректна:** роастяться **всі 4 сервісні акаунти обох доменів** з RC4
  (0x17): `svc.deathstar`, `moff.gideon` (galactic) і `svc.rebel`, `han.solo`
  (rebel child). Початковий баг (роастились лише машинні акаунти) усунено ребілдом
  (ADR 0011).
- **Детект baseline спрацьовує:** правила Elastic дали «Newly Observed RC4 Kerberos
  Service Ticket Request» і «PowerShell Kerberos Ticket Request». Отже Kerberoasting
  на цій лабі має **сильне покриття правилами** (всупереч початково очікуваному слабкому)
  — узгоджується з емпіричним висновком ADR 0010.
- Конвеєр `run-attack → collect → analyze(rules)` відпрацював (після фіксів нижче):
  6 алертів, 20 висновків rules.

## Операційні знахідки й фікси (важливо для відтворюваності)

Виявлено під час першого прогону після power-on лаби:

1. **Winlog `system.security` зупиняється після корекції годинника.** Після стрибка
   годинника на −6h Elastic Agent перестав слати Windows Security-лог (4769/4624) —
   застряг bookmark; endpoint-телеметрія Defend при цьому йшла, маскуючи проблему.
   Фікс: **рестарт Elastic Agent** на хостах → winlog дочитує від bookmark уперед.
2. **Read-only ключ має включати `.internal.alerts-security*`.** Колектор читає
   алерти з `.internal.alerts-security.alerts-*` (`collector/elastic.py`), а не з
   аліаса `.alerts-security*`. Ключ без цього патерна дає `collect` 0 алертів (не
   помилка — порожньо). Перегенеровано ключ з правильними патернами.
3. **`.env` `KIBANA_URL`** мав незамінений плейсхолдер `10.X` → виправлено `10.3`.

Усі три — регресії/наслідки power-off; додано в чеклист підйому лаби (пам'ять
проєкту `lab-adelastic`).

## Підсумок тижня 2 (завершено)

- **Готові симуляції в Caldera:** 4 adversary-профілі + 4 operations (paused, group
  `red`), маніфест у репо. **3 з 4 — one-click** (Kerberoasting, AS-REP, LSASS→SMB-lateral);
  DCSync — профіль+детект готові, виконавчий інструмент за оператором (межа CLAUDE.md).
- **Rubeus лише in-memory** (PowerSharpPack), без бінарників на диску.
- **Fact source `adir-lab`** + covered-ланцюг LSASS→SMB-lateral переведено на fact-driven
  stockpile-abilities. **Аудит 4662** увімкнено на DC.
- **Kerberoasting валідовано наскрізно:** RC4 на 4 сервісні акаунти обох доменів, детект
  baseline (2 правила), конвеєр `run-attack→collect→analyze(rules)` дав 6 алертів / 20
  висновків. Емпірично: Kerberoasting має **сильне покриття** — всупереч очікувано
  слабкому (узгоджено з ADR 0010).
- **Операційна стійкість:** знайдено й задокументовано 3 регресії power-off (winlog-стоп
  після годинника → рестарт агента; scope ключа `.internal.alerts-security*`; `KIBANA_URL`)
  + оновлено чеклист підйому лаби.

## План тижня 3

- **Повне порівняння на Kerberoasting:** прогнати через **усі 3 аналізатори**
  (`rules` / `single_pass` / `agent`), не лише rules → перші метрики `evaluate` + HTML-звіт.
- **Методологія N=5** прогонів на сценарій (агент недетермінований; середнє ± розкид).
  Застереження: `single_pass`/`agent` викликають Anthropic API (токени/вартість).
- **Прогнати AS-REP і LSASS→SMB-lateral** наживо → заповнити матрицю **очікувано слабке vs сильне покриття правилами**.
- **DCSync:** або оператор стейджить mimikatz (інструкція є), або лишаємо LSASS представником
  «очікувано сильного покриття», а DCSync — у розділ «обмеження».
- Далі за `scope.md`: тиждень 4 — recommender + контрфактична оцінка; тижні 5–6 —
  prompt injection + фінальні прогони.

## Декларація ШІ

Профілі, маніфест і цей фактаж підготовано з Claude Code; журнал — `docs/ai-usage-log.md`.
