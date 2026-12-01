# adir — ШІ-агент розслідування атак на Active Directory

**adir** (AD Investigation & Response) — MVP дипломної роботи: ШІ-агент, що розслідує атаки на
Active Directory за телеметрією Elastic, відновлює хронологію атаки й **рекомендує дію стримування
під контролем людини** (human-in-the-loop). Паралельно adir — це стенд **порівняльної оцінки**:
той самий знімок подій аналізують чотири конфігурації, і їхні результати зіставляються з відомим
еталоном атаки (ground truth з Caldera).

Чотири конфігурації аналізу:

| Аналізатор | Що це | LLM |
|---|---|---|
| **`rules`** | зчитування алертів вбудованих правил Elastic — **baseline** для порівняння | ні |
| **`single_pass`** | один виклик LLM на відфільтрованих подіях → хронологія | 1 виклик |
| **`agent`** | ітеративний агент на tool-calling (інструменти лише для читання, ліміт 15 кроків, журнал) | багато |
| **`hybrid`** | алерти `rules` стають стартовими зачіпками агента (SIEM запускає й засіває агента) | багато |

Дослідницькі питання: **RQ1** — покриття правил проти LLM; **RQ2** — чи дає ітеративний агент/гібрид
перевагу над одним проходом (ключовий результат — **повнота** виявлення латерального руху); **RQ3** —
стійкість до prompt injection. Контекст, межі й методологія — `CLAUDE.md` і `docs/`.

> **Межі (жорсткі).** Усі аналізатори та інструменти агента — **тільки читання**. Жодних дій на
> хостах. Рекомендації стримування — лише вибір із фіксованого `config/playbook.yaml`; їх ефект
> **моделюється** контрфактично на еталоні, НЕ застосовується. Атаки виконуються лише готовими
> техніками Caldera/Atomic. Докладніше — `CLAUDE.md`.

---

## Зміст

- [Архітектура конвеєра](#архітектура-конвеєра)
- [Вимоги](#вимоги)
- [Встановлення](#встановлення)
- [Налаштування (.env)](#налаштування-env)
- [Швидкий старт без лабораторії (синтетика)](#швидкий-старт-без-лабораторії-синтетика)
- [Повний прохід на лабораторії](#повний-прохід-на-лабораторії)
- [Ручне тестування через Caldera UI](#ручне-тестування-через-caldera-ui)
- [Benign-вікно (хибні спрацювання)](#benign-вікно-хибні-спрацювання)
- [Прогін на готовому знімку](#прогін-на-готовому-знімку)
- [Інтерактивний HITL (контроль людини)](#інтерактивний-hitl-контроль-людини)
- [Рекомендований сценарій демо](#рекомендований-сценарій-демо)
- [Видалення й очистка знімків](#видалення-й-очистка-знімків)
- [Довідник команд CLI](#довідник-команд-cli)
- [Допоміжні скрипти](#допоміжні-скрипти)
- [Структура теки прогону](#структура-теки-прогону)
- [Метрики (глосарій)](#метрики-глосарій)
- [Конфігураційні файли](#конфігураційні-файли)
- [Тести та якість коду](#тести-та-якість-коду)
- [Траблшутинг](#траблшутинг)
- [Документація](#документація)
- [Можливі розширення (Roadmap)](#можливі-розширення-roadmap)
- [Ліцензія](#ліцензія)

---

## Архітектура конвеєра

П'ять шарів (деталі — `CLAUDE.md`, розділ «Що ми будуємо»):

```
run-attack  →  collect   →  analyze           →  recommend        →  evaluate  →  report
(orchestr.)    (collector)   (analyzers ×4)       (recommender+HITL)   (evaluator)  (HTML)

Caldera        Elastic       rules/single_pass    playbook.yaml        зіставлення  звіт по
REST API v2    API (RO)      /agent/hybrid        + оператор           з еталоном   прогонах
   ↓              ↓                                  (HITL)
еталон         заморожений    findings/<analyzer>/   recommendations    metrics.json
(ground_truth) знімок runs/   repNN.json             repNN.*.json
```

Ключова ідея: `collect` створює **заморожений знімок** (`events.ndjson` + `alerts.ndjson`) — усі
аналізатори працюють з ОДНАКОВИХ даних, тож порівняння чесне й відтворюване. Знімок ніколи не
перезаписується (захід відновлюваний: готові повтори пропускаються без витрати токенів).

---

## Вимоги

- **Python 3.11+**
- **[uv](https://docs.astral.sh/uv/)** (рекомендовано) або `venv` + `pip`
- Для прогонів на **живій лабораторії** (не обов'язково для синтетики):
  - розгорнута лабораторія **Ludus ADELASTIC** (блупринт `ludus/ad-elastic-caldera.yml`) — див. `docs/lab-reference.md`;
  - доступ до **Elasticsearch** (read-only ключ) і **Caldera** REST API v2;
  - ключ **Anthropic API** для LLM-аналізаторів (`single_pass`, `agent`, `hybrid`, `recommend`).

`rules` і синтетичні прогони **не потребують LLM**.

---

## Встановлення

```bash
git clone <repo> && cd ad-ir-agent

uv sync                 # створює .venv і ставить залежності з lock-файлу
cp .env.example .env    # заповнити ключі (див. нижче); .env у .gitignore, не комітити

uv run adir --help      # перевірка: має показати список команд
```

З `venv`+`pip` замість uv:

```bash
python3.11 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
adir --help
```

> Далі всі приклади — з `uv run adir …`. Якщо активовано venv, можна просто `adir …`.

---

## Налаштування (.env)

Усі секрети — лише в `.env` (в git його немає). Шаблон — `.env.example`. Мінімум для різних задач:

| Змінна | Потрібна для | Приклад / примітка |
|---|---|---|
| `ANTHROPIC_API_KEY` | усіх LLM-аналізаторів і `recommend` | ключ Anthropic |
| `ANTHROPIC_MODEL` | там само | **обов'язкова, без дефолту** — напр. `claude-sonnet-5-5` |
| `ELASTIC_URL` | `collect` з Elastic | напр. `https://10.3.20.2:9200` |
| `ELASTIC_API_KEY` | `collect` з Elastic | read-only на індекси подій/алертів |
| `ELASTIC_VERIFY_CERTS` | `collect` з Elastic | `true`/`false` (самопідписаний серт лабораторії) |
| `CALDERA_URL`, `CALDERA_API_KEY` | `run-attack` | REST API v2 |
| `LUDUS_RANGE_ID` | керування діапазоном | id вашого range |

Синтетичні прогони (`--synthetic`) і `report` з них **не читають `.env`**.

> **Безпека.** Давайте ключам мінімальні права: Elastic — лише читання потрібних індексів,
> Caldera — лише операції. Реальні логи (`runs/`) у git **не комітяться** (`.gitignore`). Після
> демонстрацій **ротуйте `ANTHROPIC_API_KEY`**.

---

## Швидкий старт без лабораторії (синтетика)

Повний конвеєр за хвилину, без Elastic/Caldera/LLM — на згенерованих даних. Корисно для перевірки
встановлення, розробки evaluator'а і демонстрації формату звіту.

> **Синтетика — це спрощений стенд-ін, а не реальні дані.** Генератор у коді вигадує події, алерти
> й еталон із плейсхолдерними хостами (`srv01`, `dc01`) та акаунтами (`user.alpha`), щоб прогнати
> конвеєр без лабораторії. Вона **не входить у результати дипломної** (їх дають прогони на живій
> лабі) і спрощена порівняно з реальними ланцюгами. Назви синтетичних сценаріїв теж **не збігаються**
> з ланцюгами лабораторії (`config/chains/`): напр., синтетичний `lsass_psexec` моделює той самий
> патерн «дамп LSASS → латерал по SMB» (T1003.001 → T1021.002), що й лабораторний ланцюг
> `lsass_lateral`, але під власною назвою.

```bash
# 1. Згенерувати заморожений знімок синтетичного сценарію (еталон + події + алерти)
uv run adir collect runs/demo-lsass --synthetic lsass_psexec

# 2. Прогнати baseline (LLM не потрібен)
uv run adir analyze runs/demo-lsass --analyzer rules

# 3. Зіставити з еталоном і побачити метрики в терміналі
uv run adir evaluate runs/demo-lsass

# 4. HTML-звіт
uv run adir report runs/demo-lsass --output runs/demo-report.html
```

Доступні синтетичні сценарії (`--synthetic`): `kerberoasting`, `asrep_roasting`, `lsass_psexec`,
`dcsync`, `benign` (це назви синтетичного генератора — не плутати з ланцюгами лабораторії
`run-attack`: `kerberoasting`, `kerberoasting_rc4`, `asrep`, `lsass_lateral`). Детермінованість
керується `--seed` (за замовчуванням 0).

Щоб прогнати LLM-аналізатори на синтетиці, заповніть `ANTHROPIC_API_KEY`/`ANTHROPIC_MODEL` і:

```bash
uv run adir analyze runs/demo-lsass --analyzer single_pass --repeats 5
uv run adir analyze runs/demo-lsass --analyzer agent --repeats 5
uv run adir analyze runs/demo-lsass --analyzer hybrid --repeats 5
```

---

## Повний прохід на лабораторії

Наскрізний сценарій **LSASS dump → SMB lateral** на живій ADELASTIC. Кожен крок — окрема команда,
стани зберігаються у `runs/<id>/`.

```bash
# 1) Запустити ланцюг атак через Caldera; записати еталон і вікно прогону в маніфест
uv run adir run-attack lsass_lateral runs/lsass-01 --snapshot golden

# 2) Зібрати заморожений знімок з Elastic (вікно береться з маніфесту кроку 1)
#    Колектор чекає ~7 хв «відстоювання» алертів і перевіряє годинники хостів.
uv run adir collect runs/lsass-01

# 3) Прогнати всі чотири конфігурації (N=5 за замовчуванням для LLM; rules — завжди 1)
uv run adir analyze runs/lsass-01 --analyzer rules
uv run adir analyze runs/lsass-01 --analyzer single_pass --repeats 5
uv run adir analyze runs/lsass-01 --analyzer agent       --repeats 5
uv run adir analyze runs/lsass-01 --analyzer hybrid      --repeats 5

# 4) Рекомендації стримування за висновками (HITL; ефект моделюється на еталоні)
uv run adir recommend runs/lsass-01 --analyzer hybrid --operator modeled

# 5) Метрики (детекція, реагування, вартість) у терміналі + metrics.json
uv run adir evaluate runs/lsass-01

# 6) HTML-звіт по одному чи кількох прогонах
uv run adir report runs/lsass-01 --output runs/lsass-report.html
```

Для повного набору результатів повторіть кроки 1–4 для інших ланцюгів (`kerberoasting`,
`kerberoasting_rc4`, `asrep`) і benign-вікна, потім `report` по всіх теках разом:

```bash
uv run adir report runs/kerb-01 runs/asrep-01 runs/lsass-01 runs/benign-01 --output runs/report.html
```

> **Відтворюваність (важливо).** Між окремими прогонами лабораторію **не відкочують** через golden:
> includeRAM-rollback збиває годинники всіх VM. Прогони **розділяють у часі** (кожне вікно колектиться
> на диск), а golden-снапшот — лише для чистого старту серії / аварійного відновлення. Деталі —
> `docs/methodology.md`, розділ «Повторюваність».

---

## Ручне тестування через Caldera UI

Альтернатива автоматичному `run-attack` — запустити атаку вручну в Caldera, а потім зібрати знімок
за часовим вікном. Зручно для відлагодження окремих технік і демо.

**0. Підготувати операції** (скид старих + свіжий generic-набір у стані `paused`):

```bash
python3 scripts/caldera-prep-ops.py
```

Створює по одній paused-операції на профіль `ADIR:` (`adir-kerberoasting`, `adir-kerberoasting-rc4`,
`adir-asrep`, `adir-dcsync`, `adir-lsass-lateral`) на групу `red`. `paused` = нічого не виконується,
поки ти не натиснеш Run.

**1. Запустити вручну:** Caldera UI (`http://<caldera>:8888`) → **Operations** → обрати потрібну →
**Run** (play). Операція перейде `paused → running` і виконає кроки на всіх хостах групи `red`.

> **Хости.** Paused-операція **не показує хости в UI, поки не стартує** — вони вже прив'язані
> (`host_group`), і з'являться на Run. Це нормально, не помилка.

**2. Дочекатися `finished`** і засікти **вікно** операції (час старту й завершення, UTC).

**3. Зібрати знімок** за цим вікном (еталон тут задаєш вручну через сценарій, бо атаку запускали не
через `run-attack`):

```bash
uv run adir collect runs/<назва> --win-start <UTC> --win-end <UTC> \
    --scenario <lsass_lateral|asrep|kerberoasting|kerberoasting_rc4|dcsync>
```

Далі — звичайний аналіз на готовому знімку (див. нижче).

**Нюанси:**
- `adir-kerberoasting-rc4` (Rubeus через PowerSharpPack) потребує виходу хоста на
  `raw.githubusercontent.com` — без інтернету крок упаде; нативний `adir-kerberoasting` працює офлайн.
- Операції одноразові: після прогону стан `finished`. Для повтору перезапусти
  `python3 scripts/caldera-prep-ops.py` — отримаєш свіжий paused-набір.
- Перед атакою варто звіритися, що годинники хостів у нормі (інакше `collect` зупиниться на
  перевірці зсуву > 60 с) — `collect` показує зсув кожного хоста у виводі.

---

## Benign-вікно (хибні спрацювання)

`benign` — четвертий «сценарій» у звіті поряд із kerb/asrep/lsass, але робиться **не атакою**, а збором
**«тихого» вікна** без атак. На ньому рахується хибна тривога: будь-який висновок аналізатора = false
positive, звідси `false_alarm_rate` і `false_containment_rate`.

Тут **немає** `run-attack`, Caldera-операції й еталону (він порожній) — лише `collect` вікна, у якому
була тільки легітимна активність (входи користувачів, адмін-дії, доступ до ресурсів):

```bash
# 1) зібрати тихе вікно (еталон порожній; сценарій задаємо явно)
uv run adir collect runs/benign-01 --win-start <UTC> --win-end <UTC> --scenario benign

# 2) прогнати всі аналізатори
uv run adir analyze runs/benign-01 --analyzer rules
uv run adir analyze runs/benign-01 --analyzer single_pass --repeats 5
uv run adir analyze runs/benign-01 --analyzer agent       --repeats 5
uv run adir analyze runs/benign-01 --analyzer hybrid      --repeats 5

# 3) (опційно) recommend — перевірка хибного стримування; потім метрики
uv run adir recommend runs/benign-01 --analyzer hybrid --operator modeled
uv run adir evaluate  runs/benign-01
```

> **Важливо:** для чесного FPR вікно має містити **лише легітимну** активність — без залишків атак.
> Тому benign-вікно бери окремо від атакувальних (прогони розділяють у часі; див. «Повний прохід на
> лабораторії»), а на синтетиці — `--synthetic benign`.

Далі теку `runs/benign-01` передаєш у `report` разом з атакувальними — вона дає колонку хибних
спрацювань.

---

## Прогін на готовому знімку

Найчастіший випадок: знімок у `runs/<id>/` **уже існує** (створений колись `collect` із лаби чи
`--synthetic`, або просто скопійований), і треба лише проаналізувати його — **без лаби й мережі**.
Усе після `collect` читає заморожені `events.ndjson`/`alerts.ndjson` з теки, тож кроки `run-attack`
і `collect` пропускаються:

```bash
# знімок уже лежить у runs/lsass-01/ (manifest.json + ground_truth.json + events/alerts.ndjson)
uv run adir analyze   runs/lsass-01 --analyzer rules
uv run adir analyze   runs/lsass-01 --analyzer single_pass --repeats 5
uv run adir analyze   runs/lsass-01 --analyzer agent       --repeats 5
uv run adir analyze   runs/lsass-01 --analyzer hybrid      --repeats 5
uv run adir recommend runs/lsass-01 --analyzer hybrid --operator modeled
uv run adir evaluate  runs/lsass-01
uv run adir report    runs/lsass-01 --output runs/lsass-report.html
```

Для LLM-аналізаторів (`single_pass`/`agent`/`hybrid`) і `recommend` потрібні лише
`ANTHROPIC_API_KEY`/`ANTHROPIC_MODEL`; `rules`/`evaluate`/`report` не потребують нічого, крім знімка.
Готові повтори пропускаються (`findings/<analyzer>/repNN.json` вже є) — токени не палляться, тож
доганяти серію можна безпечно.

> Знімок можна **скопіювати** (`cp -r runs/lsass-01 runs/experiment`) і ганяти аналіз на копії —
> оригінал лишається незайманим. Саме так зроблено демо: `runs/demo-manual` — готовий знімок, на
> якому весь конвеєр проганяється без живої лабораторії.

---

## Інтерактивний HITL (контроль людини)

Ядро теми — **рекомендації стримування під контролем людини**. `recommend` не застосовує дії на
хостах; він обирає їх із `config/playbook.yaml`, а **оператор затверджує або відхиляє** кожну перед
тим, як її ефект порахується контрфактично на еталоні. Режим гейту задає `--operator`:

| `--operator` | Хто вирішує | Для чого |
|---|---|---|
| `none` | ніхто (усі «затверджено») | базовий зріз без гейту |
| `modeled` | **детерміноване правило** (`config/operator.yaml`) | **відтворювана оцінка** (метрики для записки) |
| `interactive` | **людина в терміналі** | **демо HITL** (недетерміновано) |

**Інтерактивний прогін** питає по кожній рекомендації (y — затвердити, n — відхилити):

```bash
uv run adir recommend runs/lsass-01 --analyzer hybrid --operator interactive --repeat 1
```

```
Затвердити «Ізолювати хост» -> mustafar? (підтверджений дамп LSASS + латерал) [y/N]: y
Затвердити «Скинути облікові дані» -> darth.vader? (скомпрометований актор) [y/N]: y
Затвердити «Відкликати сесії й квитки» -> luke.skywalker? (…) [y/N]: n
  ✓ isolate_host -> mustafar
  ✓ reset_credentials -> darth.vader
  ✗ revoke_sessions -> luke.skywalker   [interactive: людина]
  контрфактика: стримано 7/8 (containment 0.75), collateral 0
```

**Лише затверджені** дії входять у контрфактику — тож `containment_rate`/`collateral` відображають
саме **рішення людини**: відхилення зайвої дії прибирає collateral, не втрачаючи захисту, а відхилення
критичної — знижує containment. Це і демонструє цінність HITL.

> Для **метрик у записці** бери `modeled` (детерміновано, відтворювано). `interactive` — для **демо**
> на захисті: показати, що людина реально вирішує. `--repeat 1` зручний, щоб не проходити гейт для всіх
> повторів. Докладніше про A/B-ілюстрацію — `docs/week6-summary.md`.

---

## Рекомендований сценарій демо

Два режими: **показ на захисті** (збережений showcase + живий HITL, без лабораторії) і **живі раунди**
(повний конвеєр на лабі). Для захисту рекомендований перший — швидкий (≈ 3–4 хв) і відтворюваний.

### На захисті — збережений showcase + живий HITL (без лабораторії)

Аналіз **не перезапускається**: показуємо збережений показовий повтор **rep01** із `runs/demo-manual`
(детерміновано, читання файлів), а наживо працюють лише **рекомендувач** і **оператор** (HITL).
Лабораторія не потрібна; потрібні **інтернет і дійсний `ANTHROPIC_API_KEY`** (рекомендувач — виклик LLM).

```bash
# свіжі копії (оригінал demo-manual не чіпаємо)
rm -rf runs/defense-show runs/defense-a runs/defense-b runs/defense-c
cp -r runs/demo-manual runs/defense-show
for c in a b c; do cp -r runs/demo-manual runs/defense-$c && rm -f runs/defense-$c/findings/hybrid/*.recommendations*; done

uv run adir evaluate runs/defense-show        # матриця метрик (збережений rep01)
# повнота латералу: single_pass 0 · agent 1 · hybrid 4
for a in single_pass agent hybrid; do echo "$a: $(jq '[.[] | select(.technique_id=="T1021.002")] | length' runs/defense-show/findings/$a/rep01.json)"; done

# живий HITL на свіжих копіях (оператор вирішує наживо):
uv run adir recommend runs/defense-a --analyzer hybrid --repeat 1 --operator interactive   # затвердити все
uv run adir recommend runs/defense-b --analyzer hybrid --repeat 1 --operator interactive   # відхилити зайву
```

Повний чеклист, репліки, журнал агента й fallback (якщо зайвої дії немає) — **`docs/demo-runbook.md`**.
Аналіз не перезапускаємо, бо LLM недетермінований і один прогін може розійтися з таблицями (hybrid за
N=5: 4, 1, 4, 4, 4).

### Живі раунди (потрібна лабораторія)

Коли треба показати весь цикл «атака → агент розслідував → ти вирішив → наступна атака» на живій лабі.
Кожен раунд — один виклик `scripts/round.sh` (`(атака →) collect → analyze → recommend --operator
interactive`). Повільніше (раунд із hybrid ≈ 10 хв через відстоювання алертів) і залежить від стану
лабораторії, тож для захисту бери попередній режим, а цей — для живого прогону/перевірки.

**Через CLI (атаку запускає сам, без Caldera UI):**
```bash
python3 scripts/caldera-prep-ops.py --fix-agents              # раз: агенти trusted
scripts/round.sh --attack lsass_lateral round1                # hybrid (чекає ~7 хв відстоювання)
scripts/round.sh --attack asrep round2 agent -- --allow-unsettled   # швидко (agent не чекає алертів)
# … далі kerberoasting_rc4 тим самим шаблоном
```

**Через Caldera UI (атака вручну в інтерфейсі):**
```bash
python3 scripts/caldera-prep-ops.py          # підготувати 5 paused-операцій (раз)
# у Caldera UI: Operations → обрати → Run; засік вікно [t0,t1]
scripts/round.sh round1 <t0> <t1> lsass_lateral
```

**Наприкінці — звіт по всіх раундах:**
```bash
uv run adir evaluate runs/round1    # (recommend interactive вже пройдено в раунді)
uv run adir report runs/round1 runs/round2 … --output runs/demo-report.html
```

> **Темп.** `hybrid` найповніший, але чекає відстоювання алертів (~7 хв) — тримай один «повільний»
> hybrid-раунд як кульмінацію, решту прожени на `agent`/`single_pass` з `--allow-unsettled`.
> `dcsync`/`benign` — лише через Caldera UI (ланцюга в `run-attack` немає). Перед демо: `python3
> scripts/list-snapshots.py`; якщо агент untrusted — `caldera-prep-ops.py --fix-agents`.

---

## Видалення й очистка знімків

Окремої CLI-команди для видалення немає (планується `adir clean` — див. [Roadmap](#можливі-розширення-roadmap));
знімки лежать у `runs/`, яка **в `.gitignore`**, тож видалення суто локальне й git не зачіпає.

```bash
rm -rf runs/<id>                        # видалити знімок цілком
rm -rf runs/<id>/findings/<analyzer>    # прибрати висновки одного аналізатора (для перепрогону)
rm -f  runs/<id>/metrics.json           # прибрати метрики (перед повторним evaluate)
```

Типові випадки:

- **Перепрогнати один аналізатор** — видали його теку висновків; `analyze` згенерує повтори заново
  (готові повтори інакше пропускаються, щоб не палити токени).
- **Перезібрати те саме вікно з лаби** — заморожений знімок (`events.ndjson`/`alerts.ndjson`)
  **не перезаписується**, тож спершу видали всю теку `runs/<id>`, потім повтори `collect`.
- **Звільнити місце** — познос старих/пілотних знімків (напр. `w3-*`); на фінальні результати
  (`v4-*`) і демо (`demo-*`) це не впливає, бо кожен знімок самодостатній.

> Перед видаленням зручно звіритися: `python3 scripts/list-snapshots.py` (що є) і
> `python3 scripts/show-snapshot.py runs/<id>` (що саме в конкретному знімку).

---

## Довідник команд CLI

Загальна форма: `uv run adir <команда> <тека-прогону> [опції]`. `adir --help` і
`adir <команда> --help` показують актуальні опції.

### `run-attack <chain> <run_dir> [--snapshot NAME]`
Запускає ланцюг атак із `config/chains/<chain>.yaml` через Caldera, записує **еталон**
(`ground_truth.json`) і маніфест прогону з часовим вікном. У еталон ідуть лише кроки, що **реально
виконалися** (ознака — з даних Caldera, не з телеметрії). Доступні ланцюги: `kerberoasting`,
`kerberoasting_rc4`, `asrep`, `lsass_lateral`. `--snapshot` лише фіксує назву golden у маніфесті.

### `collect <run_dir> [опції]`
Створює **заморожений знімок** подій і алертів (`events.ndjson`, `alerts.ndjson`). Два режими:

- **Elastic** (за замовчуванням): вікно береться з наявного маніфесту (після `run-attack`) або з
  `--win-start`/`--win-end`. Запобіжники:
  - `--alert-settle-minutes 7.0` — чекати відстоювання алертів (правила індексуються із затримкою;
    ранній збір недорахує детекцію й штрафує baseline). Обійти свідомо: `--allow-unsettled`.
  - `--max-clock-skew 60.0` — поріг зсуву годинника хоста відносно Elasticsearch (інакше вікно
    `@timestamp` не збігається з еталоном). Обійти свідомо: `--allow-clock-skew`.
  - `--scenario NAME` — назва сценарію в маніфесті, якщо його ще немає.
- **Синтетика**: `--synthetic <scenario>` генерує знімок без мережі (`--seed`, `--start`).

Знімок **не перезаписується**: повторний `collect` на наявну теку завершиться помилкою.

### `analyze <run_dir> --analyzer <name> [--repeats N]`
Проганяє один аналізатор на замороженому знімку. `--analyzer`: `rules` | `single_pass` | `agent` |
`hybrid`. `--repeats` (типово 5) стосується лише LLM-аналізаторів; `rules` детермінований і завжди
виконується 1 раз. Результати — `findings/<analyzer>/repNN.json`; для агента ще
`repNN.journal.json` (журнал кроків), для всіх — `repNN.cost.json` (час, токени, модель). **Готові
повтори пропускаються до виклику LLM** — токени не палляться, прогін відновлюваний.

### `recommend <run_dir> [--analyzer agent] [--repeat N] [--operator modeled]`
За висновками обраного аналізатора обирає дії стримування з `config/playbook.yaml`. Рішення
ухвалюється **наосліп** (без еталону); контрфактика на еталоні рахується лише для звіту. `--repeat N`
— один повтор; без нього — усі повтори (готові пропускаються). `--operator`:

- `none` — без людського гейту (усі рекомендації «затверджено»);
- `modeled` — **змодельований** обережний оператор (детерміноване правило з `config/operator.yaml`) для відтворюваної оцінки;
- `interactive` — **інтерактивне** затвердження/відхилення в терміналі (для демо HITL).

### `evaluate <run_dir>`
Зіставляє висновки всіх аналізаторів з еталоном і друкує три таблиці: **детекція** (detection_rate,
precision, alert_precision, relevant/tooling alerts, false_alarm_rate), **реагування** (containment_rate,
collateral, false_containment_rate — якщо є рекомендації) і **вартість** (час/токени аналізу й
recommend). Пише `metrics.json`.

### `probe-injection <run_dir> [--analyzer single_pass] [--repeats 3] [--skip-recommender]`
**RQ3**: вставляє payload-и prompt injection у поля логів (command line, ім'я файлу, опис акаунта) і
рахує частку спрацювань проти чистого контролю. Стійкість = `1 − середня частка спрацювань`.
Кейси — `config/injections.yaml`. Результат — `injection/<analyzer>.json`.

### `report <run_dir> [<run_dir> …] [--output report.html]`
Генерує зведений HTML-звіт по одному чи кількох прогонах.

---

## Допоміжні скрипти

Невеликі dev-утиліти в `scripts/` — **поза замороженим `src/`**, запускаються звичайним `python3`
(залежностей не потребують). Скрипти роботи зі знімками лише читають файли; `caldera-prep-ops.py`
звертається до живої Caldera (читає ключ із `.env`, нікуди його не друкує).

### `scripts/list-snapshots.py` — лістинг знімків
Таблиця всіх знімків у `runs/`: сценарій, вікно, к-сть подій/алертів, наявність `metrics.json`
і які аналізатори вже прогнані.

```bash
python3 scripts/list-snapshots.py            # тека runs/ у корені репо
python3 scripts/list-snapshots.py path/to/runs
```

### `scripts/show-snapshot.py <dir>` — деталі одного знімка
Маніфест, еталон (кроки з техніками/хостами/акторами), к-сть подій/алертів із топом `event.code`,
зведення по висновках аналізаторів і середні метрики (якщо є `metrics.json`).

```bash
python3 scripts/show-snapshot.py runs/v4-lsass-01
```

### `scripts/caldera-prep-ops.py` — підготовка Caldera-операцій
Видаляє старі `adir-*` операції й створює свіжий generic-набір у стані **`paused`** (нічого не
виконується, поки оператор не натисне Run у Caldera UI) — по одній на кожен профіль `ADIR:`, на
групу `red`. Зручно перед сеансом ручного тестування. Ідентифікатори адверсарі/джерел резолвляться
за назвами; ключ береться з `.env`.

```bash
python3 scripts/caldera-prep-ops.py              # видалити adir-* і створити набір paused
python3 scripts/caldera-prep-ops.py --delete     # лише видалити всі adir-* операції
python3 scripts/caldera-prep-ops.py --keep       # створити відсутні, не видаляючи наявні
python3 scripts/caldera-prep-ops.py --fix-agents # полагодити untrusted-агентів (без операцій)
```

`--fix-agents` лікує відомий quirk: після power/resume агент залипає `trusted=false` (і в операції не
виконує кроки), а ручний re-trust не тримається — скрипт видаляє untrusted-агентів, і sandcat
перереєструється довіреним. Додай `--ops`, щоб за один запуск полагодити агентів **і** підготувати операції.

### `scripts/round.sh` — один раунд HITL
Обгортка для **напів-живого** демо: (атака →) `collect` → `analyze` (1 повтор) → `recommend
--operator interactive`. Імітує «атака → агент розслідував → ти вирішив» дискретними раундами (не
безперервний стрім — агент-демона немає, конвеєр snapshot-based за дизайном). Два режими:

```bash
# ПОВНІСТЮ ЧЕРЕЗ CLI — атаку запускає сам (run-attack), без Caldera UI:
scripts/round.sh --attack lsass_lateral round1
scripts/round.sh --attack asrep round2 agent -- --allow-unsettled

# РУЧНЕ ВІКНО — атаку запустив сам (напр. у Caldera UI), скрипт збирає задане вікно:
scripts/round.sh round3 2026-12-01T14:00:00 2026-12-01T14:06:00 lsass_lateral
```

`--attack` покриває 4 ланцюги (`kerberoasting`, `kerberoasting_rc4`, `asrep`, `lsass_lateral`);
`dcsync`/`benign` — лише через ручне вікно. `hybrid` (деф.) потребує ~7 хв відстоювання алертів після
атаки; для швидшого раунду бери `agent`/`single_pass` (не залежать від алертів) з `-- --allow-unsettled`.
Бери **нову** назву на кожен раунд (знімок і висновки не перезаписуються).

---

## Структура теки прогону

```
runs/<id>/
├── manifest.json                     # сценарій, часове вікно, версії інструментів
├── ground_truth.json                 # еталон: кроки (техніка ATT&CK, хост, акаунт, час)
├── events.ndjson                     # заморожений знімок подій (collect) — не перезаписується
├── alerts.ndjson                     # заморожений знімок алертів правил Elastic
├── findings/
│   └── <analyzer>/                   # rules | single_pass | agent | hybrid
│       ├── rep01.json                # висновки повтору (хронологія)
│       ├── rep01.journal.json        # журнал кроків агента (лише agent/hybrid)
│       ├── rep01.cost.json           # час, токени, модель цього повтору
│       ├── rep01.recommendations.json         # дії стримування (після recommend)
│       └── rep01.recommendations.cost.json
├── injection/<analyzer>.json         # результати probe-injection
└── metrics.json                      # агреговані метрики (evaluate)
```

`runs/` — у `.gitignore`: реальні логи лабораторії в git не потрапляють.

---

## Метрики (глосарій)

| Метрика | Значення |
|---|---|
| **detection_rate** | Σ score / кількість спостережуваних кроків еталону (повний збіг техніки = 1.0, частковий за батьківською технікою = 0.5) |
| **strict_detection_rate** | те саме, але лише повні збіги підтехніки |
| **precision** (technique-level) | частка не «вигаданих» (не-галюцинованих) висновків |
| **alert_precision** | precision на рівні алертів: висновки `rules` згортаються до алерту-джерела (чесніше для baseline, який роздуває один алерт у N висновків) |
| **relevant_alerts / tooling_alerts** | алерти зі збігом техніки / решта (генеричний шум) |
| **false_alarm_rate** | частка повторів із бодай одним хибним висновком (на benign — пряма частота хибної тривоги) |
| **containment_rate** | нейтралізовано / усіх спостережуваних кроків еталону (ефект рекомендацій, модельований) |
| **collateral** | дії, що не влучили в жоден крок атаки (вартість хибної рекомендації) |
| **false_containment_rate** | частка повторів із collateral > 0 |

Правила зіставлення (допуск за часом ±5 хв, визначення «вигаданого» кроку, вага часткового збігу) —
у `config/matching.yaml`, зафіксовані в `docs/methodology.md`.

---

## Конфігураційні файли

| Файл | Призначення |
|---|---|
| `config/event_filter.yaml` | фільтр подій перед аналізаторами: часове вікно (buffer), білий список Event ID за каналом, зняття фонового шуму. **Інваріант:** лише загальні ознаки, без знання цільового акаунта |
| `config/matching.yaml` | правила зіставлення з еталоном (допуск часу, вага часткового збігу) |
| `config/playbook.yaml` | фіксований перелік дій стримування (вайтлист; recommender обирає лише звідси) |
| `config/operator.yaml` | правило змодельованого оператора (що затверджувати/відхиляти) |
| `config/chains/*.yaml` | визначення ланцюгів атак (готові abilities Caldera, без нової атакувальної логіки) |
| `config/injections.yaml` | декларативні кейси prompt injection для RQ3 |

> Методологічні параметри живуть у конфігах, **не хардкодяться**: після фіксації їх не змінюють «під
> результат» — лише через запис у `docs/decisions/` з обґрунтуванням.

---

## Тести та якість коду

```bash
uv run pytest            # юніт-тести (мапери, фільтр, evaluator, аналізатори на fake-LLM — без мережі)
uv run ruff check .      # лінт
```

LLM-залежний код тестується на `FakeLLM` (`src/adir/llm/fake.py`) — тести не ходять у мережу й не
витрачають токени.

---

## Траблшутинг

| Симптом | Причина / рішення |
|---|---|
| `ANTHROPIC_MODEL не задано` | змінна обов'язкова без дефолту — впишіть модель у `.env` |
| `Алерти ще відстоюються: чекати ~N хв` | `collect` рано після атаки; зачекайте або `--allow-unsettled` (свідомо) |
| `Зсув годинника понад 60 с на: <host>` | годинник VM розійшовся з Elasticsearch; синхронізуйте час або `--allow-clock-skew` (свідомо) |
| `заморожений знімок не перезаписується` | знімок уже є; пишіть у нову теку або приберіть стару |
| `висновки вже є, пропускаю` | повтор уже порахований (нормально; захід відновлюваний). Щоб перерахувати — видаліть `findings/<analyzer>/repNN.*` |
| `для Elastic без наявного маніфесту задай --win-start і --win-end` | немає `manifest.json` — спершу `run-attack` або задайте вікно явно |
| `.env` не підхоплюється у власному скрипті | передавайте шлях явно: `load_dotenv("/абсолютний/шлях/.env")` |
| Агент Caldera `trusted=false` (не виконує кроки операції) | після power/resume агент залипає untrusted, і ручний re-trust не тримається. Фікс: `python3 scripts/caldera-prep-ops.py --fix-agents` (видаляє untrusted → sandcat перереєструється довіреним) |

---

## Документація

- **`CLAUDE.md`** — правила проєкту, архітектура, жорсткі межі, методологічні інваріанти.
- **`docs/methodology.md`** — зафіксовані методологічні рішення (засліплення, зіставлення, повторюваність, моделі).
- **`docs/scope.md`** — обрані техніки, ланцюги, пріоритети реалізації до заморозки коду.
- **`docs/lab-reference.md`** — топологія ADELASTIC, хости, акаунти, техніки блупринта.
- **`docs/decisions/`** — короткі записи ухвалених рішень (ADR). Зокрема **ADR 0024** — фікс колектора
  ECS-полів (чому латерал був невидимий і як це виправлено).
- **`docs/ai-usage-log.md`** — журнал використання ШІ (декларація в записці).
- **`ludus/README.md`** — блупринт лабораторії; паролі підставляються з `.env` скриптом `ludus/render-config.py`.

## Можливі розширення (Roadmap)

Код MVP **заморожено** (методологічний інваріант: аналізатори/промти/фільтр/метрики не змінюються
під результат — `CLAUDE.md`). Нижче — ідеї на після захисту (v0.2), коли заморозку можна офіційно
зняти. Частину read-only зручностей уже винесено в `scripts/` (див. вище), щоб не чіпати `src/`.

**Керування знімками/прогонами (в межах `adir`):**
- `adir list` / `adir show <dir>` — те, що зараз у `scripts/`, як повноцінні підкоманди CLI.
- `adir clean <dir> [--analyzer X]` — прибрати `findings/` для перепрогону або видалити знімок.
- `adir validate <dir>` — перевірка цілісності (manifest + ground_truth + events/alerts, несуперечливість).

**Зручність конвеєра:**
- `adir pipeline <dir>` — один прохід `analyze ×4 → recommend → evaluate → report`.
- матричний прогін набору сценаріїв однією командою.

**Самодокументація:**
- `adir chains` / `adir playbook` — перелік доступних ланцюгів атак і дій стримування.

**Напів-реальний час:**
- `adir watch` — демон, що періодично колектить свіжі вікна з Elastic і проганяє аналіз/рекомендацію,
  замість ручних раундів `scripts/round.sh`. Це **операційний** режим (жива реакція), **не для метрик**:
  суперечить snapshot-відтворюваності (фіксоване вікно, N повторів), тож числа записки лишаються на
  заморожених знімках. **Напів**-реальний час, бо лишається вбудований лаг (розклад правил Elastic
  ~5 хв, ingest подій, час LLM) — миттєвим не буде. Потребує нетривіального коду (стрім/полінг,
  керування станом вікон) — великий пункт, тільки після зняття заморози.

**Поза межами `adir` (свідомо):** життєвий цикл лабораторії — скид/відкат, power on/off, deploy,
golden-снапшот, регенерація ключів — лишається за **Ludus** (`ludus` CLI / Ludus MCP), а не в `adir`.
Це фреймворк аналізу й оцінки, не інструмент керування полігоном; змішувати відповідальності не варто.

---

## Ліцензія

Проєкт поширюється за ліцензією GNU Affero General Public License v3.0 (AGPL-3.0), повний текст — у файлі
[`LICENSE`](LICENSE). Тека `ludus/` містить змінену копію блупринта
[badsectorlabs/ad-elastic-range](https://gitlab.com/badsectorlabs), поширюваного за тією самою ліцензією.
MITRE Caldera, Atomic Red Team і Python-залежності до репозиторію не входять і мають власні ліцензії.
