# Ротація паролів лабораторії (варіант A)

> Чеклист на випадок публічного репо. Історія git зберігає старі паролі блупринта у відкритому
> тексті (до коміту, що виніс їх у `.env`); історію **не переписуємо** (ADR 0025 — хеші потрібні
> записці). Натомість робимо леаковані паролі **недійсними**: знесенням лабораторії або ротацією.
> Файл не містить секретів.

## Коли

Публікувати репо можна будь-коли — старі паролі небезпечні лише поки існує лабораторія, проти якої
вони діють. Демо на захисті працює на **заморожених знімках** (`runs/`, `docs/demo-assets/` —
локально, у `.gitignore`), тож жива лаба для показу не обов'язкова. Перевір це — і ротацію/знесення
можна робити навіть до захисту.

## Трек 1 — знести range (рекомендовано для disposable-лаби)

Нема лаби → паролі з історії ні до чого не підходять.

- [ ] Переконатися, що все потрібне вже на диску: `runs/` (знімки, findings, рекомендації),
      `runs/*.html`, `docs/demo-assets/*.png`. Вони gitignored, але локально є — захист спирається
      на них, не на живу лабу.
- [ ] Знести діапазон: `ludus range rm` (або через Ludus MCP `powerOffRange` + видалення range).
- [ ] Відкликати API-ключі лаби: Ludus (`LUDUS_API_KEY`), Elastic (`adir-readonly` → `ELASTIC_API_KEY`),
      Caldera (`CALDERA_API_KEY`).
- [ ] Готово — паролі в історії git більше нічого не відмикають.

## Трек 2 — справжня ротація (якщо лаба лишається живою)

> ⚠️ Ludus-роль AD-контенту (`ludus_bulk_ad_content`) зазвичай ставить пароль **лише при створенні**
> акаунта — проста зміна в `.env` + redeploy може НЕ перезаписати паролі наявних користувачів.
> Надійно — через **rebuild** діапазону.

1. [ ] Згенерувати 16 нових паролів (напр. `openssl rand -base64 18` на кожен), занести в менеджер
       паролів. Не лишати в історії шелу, не в git.
2. [ ] Оновити локальний `.env` новими значеннями 16 змінних лабораторії
       (`DARTH_VADER_PASSWORD … TATOOINE_SA_PASSWORD`, блок «Паролі лабораторії» в `.env.example`).
       `.env` gitignored — **не комітити**.
3. [ ] Застосувати з rebuild (паролі вшиті в AD/SQL/Elastic keystore/Caldera, тому redeploy без rm
       ненадійний):
       ```
       python3 ludus/render-config.py > /tmp/adelastic.yml
       ludus range config set -f /tmp/adelastic.yml && rm /tmp/adelastic.yml
       ludus range rm        # потім:
       ludus range deploy    # повна перебудова з новими кредами
       ```
4. [ ] Відновити похідні артефакти:
   - [ ] **Elastic read-only ключ** `adir-readonly`: перегенерувати суперкористувачем `elastic`
         з новим `ELASTIC_SUPERUSER_PASSWORD` (`POST _security/api_key`), оновити `ELASTIC_API_KEY`.
   - [ ] **Caldera agent runas** (scheduled task на 4 хостах): `python3 ludus/apply-caldera-runas.py`
         — бере нові `DARTH_VADER_PASSWORD`/`LUKE_SKYWALKER_PASSWORD`.
   - [ ] **Caldera admin** / `CALDERA_API_KEY` — оновити, якщо міняв.
   - [ ] Sysmon event 10 / Defend detect / аудит 4662 — rebuild із блупринта відновлює (ADR 0012/0017);
         за потреби `ludus/apply-sysmon-processaccess.ps1`.
   - [ ] Перевірити годинники (ADR 0008) і зняти **новий golden**.
5. [ ] Ротувати ключі, що світилися поза лабою:
   - [ ] **`ANTHROPIC_API_KEY`** — світився в транскрипті підготовки до публікації; ротувати в
         консолі Anthropic.
   - [ ] За потреби: `LUDUS_SSH_PASSWORD`, `WINRM_PASSWORD`.

## Перевірка (обидва треки)

- [ ] Старі паролі не працюють: `elastic` старим → 401; логін `darth.vader` старим → fail.
      (Трек 1: сервіс недосяжний узагалі.)
- [ ] Трек 2: нові працюють — ES read=200/write=403, Caldera 4/4 online, WinRM OK.

## Не робити

- [ ] **Не переписувати історію git** (ADR 0025 — хеші `26e0bbf` тощо потрібні записці). Ротація/
      знесення роблять паролі недійсними без переписування — саме тому обрано варіант A.

Деталі лаби — `docs/lab-reference.md`; рішення про публікацію — `docs/decisions/0025-public-repo-credentials-license.md`.
