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

| Акаунт | SPN | Пароль |
|---|---|---|
| `moff.gideon` | `HTTP/fleet.galactic.empire` | `Mand4lorian!` |
| `svc.deathstar` | `MSSQLSvc/mustafar.galactic.empire:SQLPROD` | `Sup3rL4ser!` |
| `svc.rebel` | `MSSQLSvc/tatooine.rebel.galactic.empire:SQLPROD` | `R3sistance!` |
| `han.solo` | `MSSQLSvc/tatooine.rebel.galactic.empire:HR` | `Kessel_Run12!` |

> `:1433` тримає машинний акаунт (SQL під `NT AUTHORITY\Network Service`), тому
> сервісні акаунти отримують унікальний іменований інстанс — повністю roastable.

## Встановлення ролей і застосування (виконується оператором)

```
# встановити локальну роль на Ludus-сервер
ludus ansible roles add -d ludus/roles/adir_set_spns

# оновити конфіг діапазону ADELASTIC
ludus range config set -f ludus/ad-elastic-caldera.yml   # для потрібного діапазону

# (руйнівно) чистий передеплой
ludus range rm && ludus range deploy
```

> Паролі тут — лабораторні, задокументовані в блупринті BSL. Реальні ключі/доступи
> — лише в `.env` (див. корінь репозиторію).
