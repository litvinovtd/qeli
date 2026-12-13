# Qeli 0.8.7 Beta — in development

[English](#english) · [Русский](#русский)

## Русский

Версия 0.8.7 в разработке и ещё не опубликована. Для установки используйте
[опубликованный релиз 0.8.6 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.6).

- Панель и CLI используют штатный updater для `.deb` и Docker. В Windows и
  macOS проверка версий требует полного туннеля, kill switch и DNS через VPN.
- Уведомления о состоянии VPN-обработчика работают без панели. Доставка
  перебирает допустимые IP получателя, отзыв доступа имеет отдельное событие,
  а история доступна при сбое обработчика и обновляется после пробной отправки.
- Linux updater сохраняет пакет для отката и подтверждает готовность VPN перед
  обновлением кэша. В Docker Compose он проверяет ID образа после пересоздания
  целевого сервиса. Версионные теги Docker выставляются после smoke-тестов и
  подписи, а пересобранные Linux-файлы сверяются с SHA-256 сертификации.
- После частичного запуска служба Windows сохраняет состояние, необходимое для очистки firewall и адаптера.
- OpenWrt сохраняет действующий INI при ошибке обновления firewall.
- API получает страницу сессий и сводные счётчики от обработчика VPN. Запись базы
  пользователей выполняется в пуле для блокирующих операций.
- Android повторяет неудачное удаление отчёта. iOS реже опрашивает пустую очередь
  и обновляет статистику в простое.
- Direct Peer ищет кандидатов по VPN-адресу и IPv4-префиксу перед проверкой разрешения.

- При замене сессии по TCP или UDP сервер ждёт подтверждения AuthOK от
  обновлённого клиента. Если ответ потерялся, прежняя сессия продолжает работу.
  Компактный AuthOK передаёт до 256 объявляемых маршрутов. Списки, которые
  помещаются в обычный формат, доступны клиентам 0.8.6.
- Linux: пакетная запись ускоряет подходящие TCP FakeTLS-профили с явным
  `Recordizer off`. Она отправляет готовые legacy-записи без таймера ожидания
  и не меняет их формат. `required` и `prefer` работают как раньше. См.
  [условия и отключение](https://github.com/litvinovtd/qeli/blob/v0.8.7/docs/ru/reference/RECORDIZER.md#пакетная-запись-tcp-faketls-без-recordizer-087).
  [Пакетная запись TCP FakeTLS: A/B 0.8.7](https://github.com/litvinovtd/qeli/blob/v0.8.7/docs/ru/reports/benchmarks/faketls_legacy_socket_batch_2026-12-13.md).
- `QELI_RECORDIZER_SOCKET_BATCH=1` — отдельная опция для согласованного
  Recordizer `opportunistic`, по умолчанию выключена; `timed` не меняется.
  В лабораторном TCP P4 A/B прирост на насыщении: FakeTLS **+7,5% / +9,9%**,
  OBFS **+6,5% / +4,6%**, OBFS-AWG **+3,7% / +2,8%** (IPv4 download / IPv6 upload).
  При равной скорости с опцией не было TUN drops и ретрансляций;
  на насыщении счётчики потерь улучшились не везде. [Методика, SHA и таблицы A/B](https://github.com/litvinovtd/qeli/blob/v0.8.7/docs/ru/reports/benchmarks/faketls_legacy_socket_batch_2026-12-13.md#ab-готовых-записей-recordizer-087).
- TCP OBFS и OBFS-AWG на Linux: пакетная запись выключена по умолчанию;
  `QELI_OBFS_SOCKET_BATCH=1` в окружении сервера включает её при явном `off` и WebSocket-fronting.
  [Условия и откат](https://github.com/litvinovtd/qeli/blob/v0.8.7/docs/ru/reference/RECORDIZER.md#пакетная-запись-tcp-obfs-и-obfs-awg-по-запросу).

## English

Version 0.8.7 is in development and has not been published.
For installations, use the [published 0.8.6 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.6).

- The panel and CLI direct `.deb` and Docker upgrades to the supported updater.
  Windows and macOS release checks require a full tunnel, kill switch, and tunnel DNS.
- Worker availability alerts work with the panel disabled. Delivery tries
  alternative public IPs, access revocation has its own event, and delivery
  history stays available during worker faults and refreshes after a test.
- The Linux updater retains the rollback package and verifies VPN readiness before
  updating the cache. Docker Compose updates verify the selected service's running
  image ID. Docker version tags follow smoke tests and signing, and rebuilt Linux
  release files must match the certified SHA-256 values.
- Windows retains responsibility for firewall and adapter cleanup after a partial service start.
- OpenWrt preserves the active INI when firewall synchronization fails.
- The API receives session pages and aggregate counters from the VPN worker. User
  database mutations run in the blocking task pool.
- Android retries failed report deletion. iOS polls the empty receive queue and
  publishes idle statistics less frequently.
- On TCP or UDP session replacement, the server waits for AuthOK confirmation
  from an updated client. The previous session keeps working if that response
  is lost. Compact AuthOK carries up to 256 advertised routes. Clients on
  0.8.6 can still use lists that fit the standard format.
- Linux: socket batching speeds up eligible TCP FakeTLS profiles with explicit
  `Recordizer off`. It writes ready legacy records without an accumulation timer
  or changes to the record format. `required` and `prefer` are unchanged. See
  [eligibility and opt-out](https://github.com/litvinovtd/qeli/blob/v0.8.7/docs/eng/reference/RECORDIZER.md#legacy-tcp-faketls-socket-batching-087).
  [TCP FakeTLS socket batching: 0.8.7 A/B](https://github.com/litvinovtd/qeli/blob/v0.8.7/docs/eng/reports/benchmarks/faketls_legacy_socket_batch_2026-12-13.md).
- `QELI_RECORDIZER_SOCKET_BATCH=1` is an opt-in for negotiated Recordizer
  `opportunistic`, off by default; `timed` is unchanged. Saturated lab TCP P4
  gains: FakeTLS **+7.5% / +9.9%**, OBFS **+6.5% / +4.6%**, OBFS-AWG **+3.7% / +2.8%**
  (IPv4 download / IPv6 upload). The batching arm had no TUN drops or retransmits
  at matched load; saturation counters did not improve everywhere.
  [Methodology, SHA and A/B tables](https://github.com/litvinovtd/qeli/blob/v0.8.7/docs/eng/reports/benchmarks/faketls_legacy_socket_batch_2026-12-13.md#ready-recordizer-socket-batching-ab-087).
- Linux TCP OBFS and OBFS-AWG socket batching stays off by default. Set
  `QELI_OBFS_SOCKET_BATCH=1` in the server environment with explicit `off` and WebSocket fronting.
  [Eligibility and rollback](https://github.com/litvinovtd/qeli/blob/v0.8.7/docs/eng/reference/RECORDIZER.md#opt-in-tcp-obfs-and-obfs-awg-socket-batching).
- Direct Peer indexes VPN addresses and IPv4 prefixes before checking the grant.
