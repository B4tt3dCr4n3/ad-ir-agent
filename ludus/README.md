# Ludus — конфіг лабораторії ADELASTIC (виправлений)

Джерело істини для діапазону **ADELASTIC** (range №3). Тут лежить виправлений
блупринт і власні ролі, щоб лабу можна було відтворити «як має бути».

## Файли

- `ad-elastic-caldera.yml` — виправлений конфіг діапазону (блупринт `ad-elastic-caldera`).
- `roles/adir_set_spns/` — локальна роль: ставить SPN на наявні акаунти через
  `microsoft.ad.user`. Потрібна, бо `badsectorlabs.ludus_windows_utils.ludus_bulk_ad_content`
  v1.2.0 мовчки ігнорує ключ `spns:` у `ludus_users`.

## Що виправлено порівняно з оригінальним блупринтом

1. **Child-домен.** Оригінал робив coruscant `role: primary-dc` з FQDN
   `rebel.galactic.empire` і коментарем «Ludus handles child DC promotion
   natively» — це НЕВІРНО: Ludus створює окремий ліс (без trust). Виправлено:
   coruscant — `member` домену `galactic.empire`, промоутиться в child-домен
   офіційною роллю `badsectorlabs.ludus_windows_utils.ludus_child_domain`.
   Транзитивний parent↔child trust створюється автоматично.
   (`child-dc` не є валідним `domain.role` — лише `primary-dc`/`alt-dc`/`member`.)
2. **SPN не застосовувались.** `ludus_bulk_ad_content` v1.2.0 ігнорує `spns:`.
   SPN тепер ставить роль `adir_set_spns`. Додано і `han.solo`, якому оригінал
   SPN взагалі не давав.
3. **tatooine** приєднується до child-домену вручну (`ludus_child_domain_join`
   на coruscant), бо Ludus не знає DC домену `rebel.galactic.empire`.

## Kerberoasting-цілі (SPN ставить `adir_set_spns`)

| Акаунт | SPN | Змінна пароля в `.env` |
|---|---|---|
| `moff.gideon` | `HTTP/fleet.galactic.empire` | `MOFF_GIDEON_PASSWORD` |
| `svc.deathstar` | `MSSQLSvc/mustafar.galactic.empire:SQLPROD` | `SVC_DEATHSTAR_PASSWORD` |
| `svc.rebel` | `MSSQLSvc/tatooine.rebel.galactic.empire:SQLPROD` | `SVC_REBEL_PASSWORD` |
| `han.solo` | `MSSQLSvc/tatooine.rebel.galactic.empire:HR` | `HAN_SOLO_PASSWORD` |

> `:1433` тримає машинний акаунт (SQL під `NT AUTHORITY\Network Service`), тому
> сервісні акаунти отримують унікальний іменований інстанс — повністю roastable.

## Встановлення ролей і застосування (виконується оператором)

```
# встановити локальну роль на Ludus-сервер
ludus ansible roles add -d ludus/roles/adir_set_spns

# підставити паролі з .env і оновити конфіг діапазону ADELASTIC
python3 ludus/render-config.py > /tmp/adelastic.yml
ludus range config set -f /tmp/adelastic.yml   # для потрібного діапазону
rm /tmp/adelastic.yml

# (руйнівно) чистий передеплой
ludus range rm && ludus range deploy
```

> Паролі лабораторії в блупринті замінено на змінні `${...}`; значення задаються в
> `.env` (перелік — `.env.example`), а `render-config.py` підставляє їх перед
> `ludus range config set`. Відрендерений файл не комітиться. Це тестові паролі
> ізольованої лабораторії; у ранніх комітах блупринта вони лишилися відкритим текстом.
