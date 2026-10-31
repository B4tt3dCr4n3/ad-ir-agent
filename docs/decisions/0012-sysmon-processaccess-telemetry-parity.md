# ADR 0012 — Увімкнення Sysmon ProcessAccess (event 10) для паритету телеметрії

**Дата:** 2026-10-31
**Статус:** прийнято, виконано

## Контекст

Прогін LSASS→lateral (тиждень 3) показав, що LLM-аналізатори (`single_pass`, `agent`)
**повністю пропускають** LSASS-дамп (T1003.001, detection_rate 0.0), тоді як `rules`
його ловлять (1.00). Розслідування виявило причину — **асиметрію телеметрії**, а не
ваду міркування LLM:

- Sysmon у лабі (конфіг SwiftOnSecurity v74) має секцію **ProcessAccess (event 10)
  порожньою** (`onmatch="include"` без правил → нічого не логує). Тому події доступу до
  пам'яті lsass **немає в сирій телеметрії** взагалі.
- Виявлення дампа в baseline тримається на **поведінковому алерті Elastic Defend**
  (endpoint-сенсор), який `rules` читає, а LLM над фільтрованим winlog — ні.
- Отже LLM фізично не мав жодної події про доступ до lsass: «неможливо відновити з логів
  те, що не залоговано». Порівняння для технік, детектованих поведінковим сенсором, було
  несправедливим.

## Рішення

Увімкнути **Sysmon ProcessAccess (event 10)** для `lsass.exe` на всіх Windows-хостах,
щоб LLM мав той самий сирий сигнал. Щоб уникнути флуду (широкий include дає тисячі подій
на хвилину — сам Elastic Endpoint/Agent постійно читає lsass з 0x1410), правило
**виключає відомих легітимних читачів**:

```xml
<!--SYSMON EVENT ID 10 : INTER-PROCESS ACCESS [ProcessAccess]-->
<RuleGroup name="" groupRelation="or">
  <ProcessAccess onmatch="exclude">  <!-- ADIR-lsass: drop known-good lsass readers -->
    <SourceImage condition="contains">\Elastic\</SourceImage>
    <SourceImage condition="end with">MsMpEng.exe</SourceImage>
    <SourceImage condition="end with">\svchost.exe</SourceImage>
    <SourceImage condition="end with">\wininit.exe</SourceImage>
    <SourceImage condition="end with">\csrss.exe</SourceImage>
    <SourceImage condition="end with">\services.exe</SourceImage>
    <SourceImage condition="end with">\lsass.exe</SourceImage>
    <SourceImage condition="end with">\wmiprvse.exe</SourceImage>
  </ProcessAccess>
  <ProcessAccess onmatch="include">  <!-- ADIR-lsass -->
    <TargetImage name="ADIR-lsass" condition="image">lsass.exe</TargetImage>
  </ProcessAccess>
</RuleGroup>
```

Застосовано через WinRM (`Sysmon.exe -c Sysmon.xml`) на hoth/coruscant/mustafar/tatooine.
event.code 10 вже був у whitelist `config/event_filter.yaml`, тож проходить до аналізаторів.

**Чому це не порушує засліплення:** ProcessAccess — загальна, стандартна телеметрія
(зріле розгортання Sysmon її логує), а не підгонка під конкретний атакований акаунт.
Правило загальне («незвичний процес читає lsass»), виключення — відомі системні читачі,
не прив'язані до сценарію.

## Результат (верифіковано)

Справедливий перепрогін (`runs/w3-lsass_fair-01`): у вікні атаки — 4–5 подій Sysmon 10,
усі від `rundll32.exe` (comsvcs MiniDump), без Elastic-шуму.

- **T1003.001 (LSASS-дамп): single_pass 1.0, agent 1.0** (було 0.0). Обидва коректно
  цитують `rundll32 → comsvcs.dll MiniDump`, `GrantedAccess 0x1410/0x1fffff`, стек
  dbgcore під SYSTEM. **Ранній пропуск підтверджено як суто інструментальний.**
- **T1021.002 (латеральний рух): 0.0** у цьому прогоні (раніше single_pass його ловив) —
  окреме спостереження для подальшого аналізу (сигнал 4624 type 3 vs фокус на дампі).
- Загалом detection_rate LLM = 0.50 (ловить дамп, пропускає латерал); rules 1.00, але
  шумні (precision ~0.46, 61 FP).

## Застереження (відтворюваність)

Зміна Sysmon-конфіга застосована **наживо на хостах**, її **немає в golden-снапшоті й у
блупринті** — при відкаті на golden вона зникне. Повторно застосувати правило (XML вище)
після відкату, або персистити (у Sysmon-конфіг блупринта / окремий крок). Варто перезняти
golden після стабілізації.

## Альтернативи

- Додати Sysmon 11 (FileCreate `lsass*.dmp`) у whitelist — теж сигнал дампа, але шумніший
  (усі створення файлів) і менш канонічний за ProcessAccess.
- Включити Elastic Defend endpoint-події в обсяг для LLM — змінило б дизайн порівняння
  (LLM почав би бачити готові поведінкові детекти, а не сирі логи). Відкинуто: мета — чи
  може LLM над СИРИМИ логами зрівнятися з rules+Defend.
