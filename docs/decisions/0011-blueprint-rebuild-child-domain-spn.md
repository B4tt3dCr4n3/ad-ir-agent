# ADR 0011 — Перебудова лабораторії: справжній child-домен і реальні SPN

**Дата:** 2026-10-29
**Статус:** прийнято, виконано

## Контекст

Перші прогони kerberoasting показали, що атака роастить лише машинні акаунти
та `krbtgt`, а не сервісні акаунти зі SPN. Розбір виявив **два дефекти блупринта**
`ad-elastic-caldera` (успадковані з оригіналу BSL `ad-elastic-range`), а не наслідок
додавання Caldera:

1. **SPN не застосовувались.** Роль `badsectorlabs.ludus_windows_utils.ludus_bulk_ad_content`
   v1.2.0 мовчки ігнорує ключ `spns:` у `ludus_users`. Тому `svc.deathstar`,
   `moff.gideon`, `svc.rebel` лишались без SPN; `han.solo` у блупринті взагалі не мав `spns:`.
2. **«Child domain» був окремим лісом.** coruscant задавався `role: primary-dc` з FQDN
   `rebel.galactic.empire` і коментарем «Ludus handles child DC natively». Це невірно:
   Ludus не має нативного child-домену (валідні `domain.role` лише
   `primary-dc`/`alt-dc`/`member`), і такий конфіг створює **окремий ліс без trust**.

## Рішення

Перебудувати діапазон ADELASTIC з виправленого блупринта (`ludus/ad-elastic-caldera.yml`):

- **Child-домен** — coruscant як `member` домену `galactic.empire` + офіційна роль
  `badsectorlabs.ludus_windows_utils.ludus_child_domain` (промоут через
  `microsoft.ad.domain_child`). Транзитивний parent↔child trust створюється автоматично.
- **SPN** — локальна роль `adir_set_spns` (`ludus/roles/adir_set_spns`, через
  `microsoft.ad.user`), запускається на обох DC; включає `han.solo`.
- tatooine приєднується до child вручну роллю `ludus_child_domain_join`.

## Критичні пастки (інакше тихо падає)

- **README ролей `ludus_child_domain` / `ludus_child_domain_join` брешуть про назви
  змінних.** Код читає НЕпрефіксовані імена, а не задокументовані `ludus_child_domain_*`:
  - `ludus_child_domain_fqdn` (повний FQDN child, напр. `rebel.galactic.empire`),
  - `ludus_parent_domain_fqdn`, `ludus_parent_dc_ip`,
  - `ludus_domain_admin_user` / `ludus_domain_admin_password`, `ludus_safe_mode_password`,
  - join: `ludus_child_domain_fqdn`, `ludus_child_dc_ip`, `ludus_child_dc_hostname`.
  Неправильні імена → порожній IP/домен → промоут пропускається, Ludus-rescue це
  маскує (`failed=0`), coruscant тихо лишається member. Правильні імена — у блупринті.
- **Enterprise Admins.** Створення child-домену потребує EA; `darth.vader` додано в
  `Enterprise Admins`; його креди передано в `ludus_domain_admin_user/password`.
- **Caldera-агент на DC.** Роль `caldera_agent` не встановила sandcat на forest-root DC
  (hoth), а на coruscant агент не стартує через Run-key (звичайний користувач не має
  локального входу на DC). Рішення: на обох DC агент запущено як **scheduled task від
  SYSTEM** (`CalderaAgent`, AtStartup); на hoth бінарник sandcat довантажено з
  Caldera-сервера вручну. Це ручний пост-крок (не в блупринті).
- **Ludus default range.** API/`getConfig` діють на default-діапазон користувача;
  для ADELASTIC треба `ludus range default set ADELASTIC` або `-r ADELASTIC`.
- SQL під `NT AUTHORITY\Network Service` тримає `MSSQLSvc/<host>:1433` на машинному
  акаунті, тож сервісні акаунти отримують унікальний іменований інстанс
  (`:SQLPROD` / `:HR`) — повністю roastable.

## Результат (верифіковано)

Ліс `galactic.empire` + child `rebel.galactic.empire`, BiDirectional IntraForest trust;
SPN на `svc.deathstar`/`moff.gideon`/`svc.rebel`/`han.solo`; AS-REP `agent.kallus`;
Fleet 6 online; Caldera 4/4; зсув годинників ≈0; Elastic Defend detect, 1232/2162 правил.
Новий знімок `golden` (8 VM, includeRAM).

## Альтернативи

- Два окремі ліси + `ludus_ad_forest_trust` — простіше, але не «справжній child». Лишено
  як фолбек, не знадобилось.
- Ручний setspn без ребілду — не відтворювано; відкинуто на користь виправлення блупринта.
