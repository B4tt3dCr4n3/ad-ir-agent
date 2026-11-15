# ADR 0017 — Вимкнути Windows Defender рівномірно на всіх Windows-хостах

**Дата:** 2026-11-15
**Статус:** прийнято; застосовано in-place + у блупринт

## Контекст

Перший продакшн-прогін LSASS-ланцюга на новій ідентичності (ADR 0014) дав 3 дампи з 4:
на **tatooine** дамп lsass стабільно падав — `fork/exec powershell.exe: Access is denied`
(агент Caldera, замаскований під `splunkd.exe`, не міг запустити powershell). Перевірка
показала причину: **Windows Defender RealTime-protection був УВІМКНЕНИЙ на tatooine** і
блокував процес-спавн агента, тоді як на hoth/coruscant/mustafar Defender був вимкнений.

Асиметрія виникла бо `disable_defender` у блупринті стояв **лише на hoth**; на galactic-
членах Defender був off (доменний GPO з hoth), а rebel-член tatooine цей GPO не покривав.

## Рішення

**Вимкнути Windows Defender рівномірно на всіх 4 Windows-хостах** (hoth, coruscant,
mustafar, tatooine):
- **In-place:** `Set-MpPreference -DisableRealtimeMonitoring/-DisableBehaviorMonitoring`
  (+ policy-реєстр `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender` на tatooine, де
  Set-MpPreference впирався), `gpupdate`. Верифіковано: RealTime=False, Behavior=False на всіх 4.
- **Блупринт:** `gpos: [disable_defender]` додано на coruscant/mustafar/tatooine (hoth уже мав).

## Обґрунтування (для записки)

Це **не підгонка під результат**, а усунення конфліктного контролю прев'енції:

- Методологія **свідомо** тримає Elastic Defend у режимі **detect, не prevent** (ADR 0006),
  щоб атаки **виконувались** і давали телеметрію для оцінки детекції. Windows Defender, що
  **активно блокує** атаку, прямо суперечить цьому й створює нерівність між хостами.
- Предмет роботи — **детекція й розслідування**, а не вбудована прев'енція Windows. Активний
  AV, що глушить атаку до її виконання, — поза scope і спотворює еталон.
- Стандартна практика detection-лабораторій: вимкнути активну прев'енцію рівномірно, щоб
  предметом лишалась детекція.

У записці це декларується як налаштування середовища в моделі загроз («assumed breach;
вбудовану прев'енцію Windows вимкнено рівномірно, детекція — через Elastic Defend у detect»).

## Наслідки

Після фіксу LSASS-дамп виконується на всіх 4 хостах → рівні умови. Прогін до фіксу
(`runs/w5-lsass-01`, 3 дампи) відкинуто; продакшн-знімки знімаються після перезняття golden
з Defender-off.

## Альтернатива (відкинуто)

Лишити Defender як є (3/4 дампи, tatooine у обмеження) — відкинуто: нерівні умови по хостах
і конфлікт із detect-премісою важливіші за «мінімум змін лабораторії».
