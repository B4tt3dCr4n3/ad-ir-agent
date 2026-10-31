# Довідник лабораторії — ad-elastic-range

> Джерело: блупринт `badsectorlabs/ad-elastic-range` (AGPL-3.0). Використовується як стороннє середовище, цитується в роботі. Цей файл — робочий довідник для коду; перед використанням звірити з реальним станом розгорнутої лабораторії (тиждень 1).

## Топологія

- **VLAN 20 — Security Tooling:** `elastic` (10.X.20.2) — Elasticsearch + Kibana + Fleet.
- **VLAN 10 — AD Network:**
  - `hoth` / DC01 (10.X.10.10) — galactic.empire, primary DC + ADCS (ESC1, ESC8).
  - `coruscant` / SRV01 (10.X.10.11) — rebel.galactic.empire child DC.
  - `mustafar` / SRV02 (10.X.10.12) — MSSQL (galactic.empire).
  - `tatooine` / SRV03 (10.X.10.13) — MSSQL (rebel.galactic.empire).
- **VLAN 99 — Attack:** `kali` (10.X.99.1).

`X` = другий октет діапазону (`ludus range list`).

Elastic Agent + Sysmon — на всіх Windows-VM. Для основного scope працюємо з одним доменом (galactic.empire): hoth + mustafar.

## Техніки у фокусі (scope) і їхні сліди

| Техніка | ATT&CK | Ціль у лабораторії | Ключові події | Покриття правил |
|---|---|---|---|---|
| Kerberoasting | T1558.003 | galactic: moff.gideon (HTTP/fleet…), svc.deathstar (MSSQLSvc/mustafar…:SQLPROD); rebel: svc.rebel (…:SQLPROD), han.solo (…:HR) | 4769 (RC4) | очікувано слабке |
| AS-REP Roasting | T1558.004 | agent.kallus | 4768 без преаутентифікації | очікувано слабке |
| DCSync | T1003.006 | акаунт з реплікацією | 4662 (repl GUID) | очікувано сильне (потрібен аудит DS Access) |
| LSASS dump | T1003.001 | будь-який скомпрометований хост | Sysmon 10, 4656 | очікувано сильне |
| PsExec lateral | T1021.002 / T1569.002 | mustafar/hoth | 7045/4697, 4624 type 3 | очікувано сильне |

Контраст «очікувано слабке покриття правилами (Kerberoasting, AS-REP) проти очікувано сильного (DCSync, LSASS, PsExec)» — основа результату. «Очікувано» — гіпотеза, яку перевіряємо емпірично.

## Еталон

Подвійний: (1) журнал операції Caldera (що/де/коли запущено); (2) задокументовані техніки блупринта. Для кожного прогону еталон пишеться автоматично оркестратором.

## Облікові записи

Тестові credentials лабораторії задокументовані в README блупринта. У коді, звітах, записці та презентації — НЕ дублювати, знеособлювати. Для доступу — через `.env`.

## Критичні застереження (перевірити на тижні 1)

- **Годинники Windows-хостів:** виявлено зсув +6 год (ADR 0008). Перед прогонами переконатися, що зсув ≈ 0; `collect` перевіряє автоматично.

- Elastic Defend → режим **detect**: підтверджено на активній політиці `Ludus-Agent-Policy` (prevent-політика осиротіла, 0 агентів). ADR 0006.
- Вбудовані правила: блупринт увімкнув 1232/2162 (стек 9.4.2, пакет 9.4.16). Перелік зафіксовано в `docs/lab-rules-enabled.json`. НЕ підганяти під лабораторію (див. ADR 0006).
- DCSync: потрібен аудит «Directory Service Access», інакше 4662 не генерується.
- **Блупринт перебудовано (ADR 0011, 2026-10-29).** Джерело істини — `ludus/` у репо (не оригінальний блупринт): справжній child-домен `rebel.galactic.empire` (bidirectional intra-forest trust) через роль `ludus_child_domain`; SPN ставить роль `adir_set_spns` (bulk_ad_content ігнорує `spns:`). УВАГА: README цих ролей брешуть про назви змінних — реальні непрефіксовані імена див. у блупринті/ADR 0011.
- **Caldera-агенти на DC** (hoth, coruscant) запущені як SYSTEM scheduled task `CalderaAgent` (ручний пост-крок, не в блупринті) — на DC Run-key при вході не спрацьовує. Member-сервери (mustafar, tatooine) — через Run-key/autologon.
- Керування діапазоном: default range користувача = `ADELASTIC` (інакше `-r ADELASTIC`).
- Ресурси: повний блупринт ~46 GB RAM / 22 vCPU + Caldera-сервер. За браку — один домен, менше VM.
- Версії Caldera/Atomic/правил — зафіксувати для відтворюваності.
