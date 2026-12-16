# Qeli 0.8.7 Beta — in development

[English](#english) · [Русский](#русский)

## Русский

Версия 0.8.7 в разработке и ещё не опубликована. Для установки используйте
[опубликованный релиз 0.8.6 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.6).

- Конфиги 0.8.6 сохраняют прежнюю маршрутизацию между профилями. Чтобы включить
  изоляцию, задайте `[server] isolate_profiles = true`; исключения можно задать
  через `inter_profile_allow` или в панели. Режим `firewall = external` позволяет
  управлять фаерволом и маршрутизацией на хосте или маршрутизаторе.
- Панель и CLI используют штатный updater для `.deb` и Docker. В Windows и
  macOS проверка версий требует полного туннеля, kill switch и DNS через VPN.
- Уведомления о состоянии VPN-обработчика работают без панели. Доставка
  перебирает допустимые IP получателя, отзыв доступа имеет отдельное событие,
  а история доступна при сбое обработчика и обновляется после пробной отправки.
- Linux updater сохраняет пакет для отката и подтверждает готовность VPN перед
  обновлением кэша. В Docker Compose он проверяет ID образа после пересоздания
  целевого сервиса. Версионные теги Docker выставляются после smoke-тестов и
  подписи, а пересобранные Linux-файлы сверяются с SHA-256 сертификации.
  При откате на 0.8.6 updater проверяет восстановленный воркер, даже если
  старый образ не содержит команду `server-ready`.
- Служба Windows подтверждает сетевую очистку перед сменой профиля и заново
  проверяет запрос подключения после загрузки профиля. Явная ошибка сетевой
  очистки сохраняется между запусками. `wait --state disconnected` сообщает об ошибке сразу.
- macOS перепроверяет запрос подключения после очистки и отменяет новый
  запрос при отказе запуска через launchd. OpenWrt применяет INI
  и firewall из одного снимка UCI, сохраняет исходные параметры до подтверждения
  procd и повторяет прерванный откат. Если запись подтверждения прервалась,
  OpenWrt сверяет принятую конфигурацию с procd. Рабочий INI удаляется после
  подтверждения запроса на удаление экземпляра. Служба `qeli-router`
  сохраняет INI и снимок основного клиента при запуске и остановке.
- Панель получает от VPN worker страницы с поиском и сортировкой и отдельно
  получает общие счётчики. Подробные записи собираются для выбранной страницы. В разделе «Пользователи» активные адреса сгруппированы
  по учётным записям. Запись базы пользователей выполняется в пуле для блокирующих
  операций. При сбое загрузки номер страницы соответствует показанным строкам.
  Для прежних обработчиков с пагинацией сервер повторяет сбор сводки при
  обнаружении сдвига страниц. Работающий обработчик остаётся онлайн, пока
  сводка сессий временно недоступна. Панель проверяет смену процесса при
  перезапуске, готовность профилей и загруженную ревизию INI. Ошибки полного
  перезапуска привязаны к запросу.
- Android продолжает незавершённую очистку диагностики после перезапуска.
  Журнал скрывает старые записи после сохранения отметки об очистке. При
  нескольких переключениях подряд последнее включение ждёт удаления старого
  отчёта. Если отметку об очистке записать не удалось, журнал остаётся
  доступным. Повтор очистки сохраняет новые записи, даже если отметку
  о втором этапе записать не удалось. iOS реже опрашивает пустую очередь и
  обновляет статистику в простое.
- Панель исходящих туннелей подтверждает готовность по данным текущего клиента
  и сохраняет ошибку неподтверждённой остановки. Журнал ротируется во время
  работы. Редактор распознаёт ключи INI в обоих регистрах и возвращает
  актуальную ревизию после сохранения.
- Виджет и плитка Android обновляются при смене состояния VPN. Если показанное
  действие уже неприменимо, нажатие обновляет статус. Уведомления необязательны для подключения.
  Ссылки открывают подтверждение импорта. Отказ Android при запуске VPN после
  загрузки устройства фиксируется в Logcat.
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
  При обрыве клиент учитывает только целые записи, отправленные в завершённых
  WebSocket-кадрах. Это правило также применяется к пакетной записи Recordizer.
  [Условия и откат](https://github.com/litvinovtd/qeli/blob/v0.8.7/docs/ru/reference/RECORDIZER.md#пакетная-запись-tcp-obfs-и-obfs-awg-по-запросу).

## English

Version 0.8.7 is in development and has not been published.
For installations, use the [published 0.8.6 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.6).

- 0.8.6 configs retain their previous inter-profile routing. Opt in with
  `[server] isolate_profiles = true` and add exceptions via `inter_profile_allow`
  or the panel. `firewall = external` leaves firewall and forwarding to the
  host or router.
- The panel and CLI direct `.deb` and Docker upgrades to the supported updater.
  Windows and macOS release checks require a full tunnel, kill switch, and tunnel DNS.
- Worker availability alerts work with the panel disabled. Delivery tries
  alternative public IPs, access revocation has its own event, and delivery
  history stays available during worker faults and refreshes after a test.
- The Linux updater retains the rollback package and verifies VPN readiness before
  updating the cache. Docker Compose updates verify the selected service's running
  image ID. Docker version tags follow smoke tests and signing, and rebuilt Linux
  release files must match the certified SHA-256 values.
  The updater can verify worker readiness after a rollback to 0.8.6, even if
  the old image lacks the `server-ready` command.
- Windows confirms network cleanup before replacing a service profile and
  rechecks connection intent after loading the profile. An explicit network
  cleanup failure survives service starts and `wait --state disconnected` reports it immediately.
- macOS rechecks the connection request after cleanup and rolls back a new
  request if launchd rejects the start. OpenWrt uses one
  UCI snapshot for the INI and firewall, keeps the previous settings until procd
  acknowledges the update, and retries interrupted rollbacks. It queries procd
  after an interrupted acknowledgment and removes the runtime INI after procd
  acknowledges the instance deletion request. Starting or stopping `qeli-router`
  preserves the main client's INI and rollback checkpoint.
- The panel requests filtered, sorted session pages from the VPN worker and receives
  overall totals separately. Full session records are assembled for the selected page.
  The Users page groups active addresses by account.
  User database mutations run in the blocking task pool. If a page fails to
  load, the page number still matches the rows on screen. The panel retries
  totals from earlier paged workers if it detects moving page boundaries.
  A responding worker remains online while session totals are unavailable.
  The panel verifies process replacement, profile readiness and the loaded
  INI revision. Full restart errors are tied to the request.
- Android resumes unfinished diagnostic cleanup after restart. The journal
  hides old entries after saving the cleanup marker. After rapid toggles,
  the latest opt-in waits for the old report to be removed. The journal
  recovers after a failed cleanup marker write. Retrying cleanup preserves
  new entries even after a failure to record the second phase. iOS polls the
  empty receive queue and publishes idle statistics less frequently.
- Outbound tunnel readiness comes from the current client process. The panel
  retains unconfirmed cleanup errors, and logs rotate while the client runs.
  The editor reads case-insensitive INI keys and keeps the saved revision.
- The Android widget and tile refresh on VPN state changes. A tap refreshes the control
  when the displayed action no longer applies. Notification permission is optional for VPN connections.
  Profile links open import confirmation. Android service start refusals after
  boot are recorded in Logcat.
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
  On interruption, the client counts whole records from completed WebSocket
  frames, including with Recordizer batching.
  [Eligibility and rollback](https://github.com/litvinovtd/qeli/blob/v0.8.7/docs/eng/reference/RECORDIZER.md#opt-in-tcp-obfs-and-obfs-awg-socket-batching).
- Direct Peer indexes VPN addresses and IPv4 prefixes before checking the grant.
