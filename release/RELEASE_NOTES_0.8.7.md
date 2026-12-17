# Qeli 0.8.7 Beta — in development

[English](#english) · [Русский](#русский)

## Русский

Версия 0.8.7 в разработке и ещё не опубликована. Для установки используйте
[опубликованный релиз 0.8.6 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.6).

- Конфиги 0.8.6 сохраняют прежнюю маршрутизацию между профилями. Чтобы включить
  изоляцию, задайте `[server] isolate_profiles = true`; исключения можно задать
  через `inter_profile_allow` или в панели. Режим `firewall = external` позволяет
  управлять фаерволом и форвардингом на хосте или маршрутизаторе. Он поддерживает
  IPv4, IPv6 и dual-stack TUN без `SO_NETNS_COOKIE` при чистых журналах. NAT и
  форвардинг из конфигурации не применяются, `client_to_client` сохраняется, а
  IPv6 `off` блокирует транзит. По умолчанию остаётся `managed`. Смена режима в
  «Конфигурация → Форма → Общие настройки» требует полного перезапуска Qeli.
- При переименовании профиля сохраняются ключ и права пользователей. Панель
  показывает затронутые исключения при удалении и переименовании, не переносит
  их без подтверждения и предлагает списки профилей и логинов. Перед удалением
  или повторным созданием учётки удалите её исключения. `client_subnet` не может
  перекрыть чужой VPN-пул; при пересечении сетей за пирами приоритет у профиля
  отправителя. Неоднозначные чужие назначения блокируются, а сообщения о
  превышении MTU возвращаются исходной сессии разрешённой пары. Docker в режиме
  `managed` включает IPv4-форвардинг после проверки владения сетью; ошибки
  привязки DNS учитывают выбранный режим и показывают фактический порт.
- **Веб-панель.** Общие локальные компоненты daisyUI, компактные поля и кнопки,
  согласованные диалоги и формы для светлой и тёмной тем. Язык и тема доступны на
  входе и в боковом меню. В административном журнале есть постраничный просмотр и
  изменения «до / после» с маскированием секретов. Предупреждения о потерях учитывают
  последние 60 секунд, включая завершившиеся сессии; критические ошибки не исчезают
  по этому таймеру. Уточнены проверки ревизий в панели, исправлены сохранение
  черновиков, примеры API, копирование и переключатели с клавиатуры.
  Статус и диагностика различают рабочие и сохранённые настройки профиля:
  видны ожидающий перезапуск, резервные настройки из INI и отсутствие данных
  воркера. Журнал завершает запись уже начатой операции при разрыве HTTP-запроса
  и скрывает URL из прежних записей webhook.
- **Резервы и применение на ходу.** В карточке пользователя и пуле профиля
  редактируется одна запись IPv4/IPv6. Профильный резерв имеет приоритет над
  `static_ip`/`static_ipv6` аккаунта отдельно для каждого семейства. При его
  удалении действует прежний адрес, если задан. Изменения не переписывают базу
  аккаунтов и не меняют адреса текущих сессий; новые адреса выдаются при следующей
  авторизации. Воркер применяет изменения резерваций, DNS-прокси и лимитов для
  новых подключений без перезапуска. Смена DNS-слушателя, подсети пула или настроек
  TUN требует перезапуска воркера. Панель отличает ожидающие изменения от применённых.
- **DNS, DHCP, квоты и резервное копирование.** DNS-прокси корректно переходит
  с усечённого UDP на TCP и учитывает лимиты ответа и время жизни кэша. DHCP и VPN
  используют согласованный учёт адресов, аренды и карантин сохраняются. Квоты
  учитывают актуальную учётку, и новый аккаунт с тем же логином не наследует
  счётчики. Переносимый архив проверяется перед выдачей, точное восстановление
  сохраняет локальное рабочее состояние и зависимости хуков. Изменения аккаунтов
  подтверждаются воркером; исправлены проверки экспортируемых ссылок и QR-кодов.
- Панель и CLI используют штатный updater для `.deb` и Docker. В Windows и
  macOS проверка версий требует полного туннеля, kill switch и DNS через VPN.
- Уведомления о состоянии VPN-обработчика работают без панели. Доставка
  перебирает допустимые IP получателя, отзыв доступа имеет отдельное событие,
  а история доступна при сбое обработчика и обновляется после пробной отправки.
  Telegram и webhook поддерживают раздельные фильтры журналов по уровню и
  регулярному выражению; учитывается итоговый HTTP-ответ.
- Linux updater сохраняет пакет для отката и подтверждает готовность VPN перед
  обновлением кэша. В Docker Compose он проверяет ID образа после пересоздания
  целевого сервиса. Версионные теги Docker выставляются после smoke-тестов и
  подписи, а пересобранные Linux-файлы сверяются с SHA-256 сертификации.
  При откате на 0.8.6 updater проверяет восстановленный воркер, даже если
  старый образ не содержит команду `server-ready`.
  Обновление Compose сверяет конфигурацию с уже запущенным контейнером и не
  пытается автоматически откатывать сервис, если эта конфигурация изменилась
  во время обновления.
- Служба Windows подтверждает сетевую очистку перед сменой профиля и заново
  проверяет запрос подключения после загрузки профиля. Явная ошибка сетевой
  очистки сохраняется между запусками. `wait --state disconnected` сообщает об ошибке сразу.
  Windows и macOS реже обновляют неизменившийся статус в простое; скрытый Windows
  GUI не перечитывает журнал службы.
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
  обновляет статистику в простое, подтверждает команды VPN по статусу системы и
  привязывает On Demand к активному профилю. Виджет iOS сверяет подключённый профиль
  с запрошенным; ошибки перечитывания настроек не скрываются.
  iOS сохраняет намерение подключиться после записи системного профиля,
  когда On Demand может начать работать.
- Панель исходящих туннелей подтверждает готовность по данным текущего клиента
  и сохраняет ошибку неподтверждённой остановки. Журнал ротируется во время
  работы. Редактор распознаёт ключи INI в обоих регистрах и возвращает
  актуальную ревизию после сохранения.
- Виджет и плитка Android обновляются при смене состояния VPN. Если показанное
  действие уже неприменимо, нажатие обновляет статус. Уведомления необязательны для подключения.
  Ссылки открывают подтверждение импорта. Отказ Android при запуске VPN после
  загрузки устройства фиксируется в Logcat.
- **Direct Peer.** Кандидаты ищутся по VPN-адресу и IPv4-префиксу перед проверкой
  разрешения. Карточка пары показывает объявленные и наблюдаемые адреса для
  обоих направлений. Диагностика различает выбор маршрута и фактическую отправку.
  Прямой UDP проверяет внутренний пакет 1280 байт, затем ищет больший рабочий размер.
  `peer_direct_udp_pmtu = false` в `[qeli]` отключает только поиск выше базы; MTU TUN
  и туннель к серверу не меняются.
- **Сетевое восстановление.** UDP PMTU основного туннеля адаптируется к задержке
  и смене WAN. Recordizer проверяет, что бюджет фрагментации и очереди подходит для
  MTU туннеля. Роуминг нормализует IPv4-mapped IPv6-адреса, а открытие не отвечающего
  OBFS TCP ограничено по времени. Linux возобновляет автоматический NDP-прокси
  и удаляет только собственные клиентские маршруты. REALITY предупреждает о
  несовпадении SNI с `target` после авторизации, не блокируя подключение.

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
- **Справочники и комплект.** В OpenAPI добавлены описания административного журнала,
  TCP-диагностики, проверки и применения маршрутов и истории уведомлений. Инструкции
  для MikroTik CHR охватывают запуск, сбор логов и внешний фаервол.
  [Сравнение с FPTN](https://github.com/litvinovtd/qeli/blob/v0.8.7/docs/ru/reports/benchmarks/qeli_086_vs_fptn_046_2026-12-13.md)
  выполнено на Qeli 0.8.6, а не на итоговом 0.8.7; приведённые A/B для batching
  также относятся к указанным в отчёте сборкам. CI роутеров устанавливает QEMU
  без зависимости от репозитория Microsoft.
- Обновлены `rustls` 0.23.48 с `ring`, `tikv-jemallocator` 0.8.0, `rand` 0.10.5,
  `env_logger` 0.11.13 и `ml-kem` 0.3.7, синхронизированы встроенные лицензии.
  Нативные ядра Windows, macOS и Android пересобраны для зафиксированных
  промежуточных срезов. Готовность итогового комплекта 0.8.7 этим не подтверждена.

## English

Version 0.8.7 is in development and has not been published.
For installations, use the [published 0.8.6 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.6).

- 0.8.6 configs retain their previous inter-profile routing. Opt in with
  `[server] isolate_profiles = true` and add exceptions via `inter_profile_allow`
  or the panel. `firewall = external` leaves firewall and forwarding to the host
  or router. IPv4, IPv6 and dual-stack TUN work without `SO_NETNS_COOKIE` when
  journals are clean. Saved NAT and forwarding rules are not applied, IPv6 `off`
  blocks transit and `client_to_client` is unchanged. `managed` remains the
  default. Changing the mode in Configuration → Form → General requires a full restart.
- Profile renames keep the server key and account permissions. The panel shows
  affected exceptions and does not transfer them without confirmation. Exception
  forms include profile and account selectors. Remove exceptions before deleting
  or recreating an account. `client_subnet` cannot override another profile's VPN
  pool; the sender's profile takes priority for overlapping peer networks.
  Ambiguous foreign destinations are denied and MTU errors go back to the source
  session of an allowed pair. Managed Docker enables IPv4 forwarding after
  checking network ownership; DNS bind errors reflect the mode and actual port.
- **Web panel.** Self-hosted daisyUI components bring compact inputs and buttons,
  consistent dialogs and responsive forms to both themes. Theme and language
  controls are available on sign-in and in the sidebar. Administrative history has
  pagination and redacted before/after changes. Drop warnings cover the last 60
  seconds, including ended sessions; critical errors do not expire on that timer.
  Also improved revision checks, draft preservation, API examples, copy actions
  and keyboard-accessible switches.
  Status and transport diagnostics distinguish running from saved profile
  settings, with an explicit unknown comparison state. The audit journal
  finishes recording admitted operations if the HTTP caller disconnects,
  and masks webhook URLs in older entries.
- **Reservations and live settings.** The account and pool forms edit the same
  IPv4/IPv6 entry. A profile reservation overrides legacy `static_ip` or
  `static_ipv6` independently per family; removing it falls back to the account
  address if set. The account database and active leases stay unchanged; the
  next authorization uses the new address. The worker applies reservations,
  supported DNS settings and limits for new connections without restarting.
  Changing the DNS listener, pool subnet or TUN settings still requires a worker
  restart. The panel distinguishes pending changes from applied changes.
- **DNS, DHCP, quotas and backups.** DNS retries truncated UDP responses over
  TCP, observes response size limits and tracks cache lifetime. DHCP and VPN
  coordinate allocation and persist leases and quarantine. Quotas use current
  account state and a recreated username does not inherit old counters. Portable
  archives are checked before download, and exact restores preserve local state
  and hook dependencies. The worker confirms account changes; share exports
  validate size and importability, and panel QR generation was fixed.
- The panel and CLI direct `.deb` and Docker upgrades to the supported updater.
  Windows and macOS release checks require a full tunnel, kill switch, and tunnel DNS.
- Worker availability alerts work with the panel disabled. Delivery tries
  alternative public IPs, access revocation has its own event, and delivery
  history stays available during worker faults and refreshes after a test.
  Telegram and webhook support independent log rules by level and regular
  expression; delivery status uses the final HTTP response.
- The Linux updater retains the rollback package and verifies VPN readiness before
  updating the cache. Docker Compose updates verify the selected service's running
  image ID. Docker version tags follow smoke tests and signing, and rebuilt Linux
  release files must match the certified SHA-256 values.
  The updater can verify worker readiness after a rollback to 0.8.6, even if
  the old image lacks the `server-ready` command.
  Compose updates verify that saved configuration matches the running service
  and refuse automatic rollback if the configuration changes mid-update.
- Windows confirms network cleanup before replacing a service profile and
  rechecks connection intent after loading the profile. An explicit network
  cleanup failure survives service starts and `wait --state disconnected` reports it immediately.
  Windows and macOS poll unchanged status less often while idle, and the hidden
  Windows GUI stops polling service logs.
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
  empty receive queue and publishes idle statistics less frequently, confirms
  VPN commands via system status and binds On Demand to the active profile. The
  iOS widget checks the requested profile and preference-reload errors are reported.
  iOS persists the connection intent once system profile preferences have
  been saved and On Demand can start.
- Outbound tunnel readiness comes from the current client process. The panel
  retains unconfirmed cleanup errors, and logs rotate while the client runs.
  The editor reads case-insensitive INI keys and keeps the saved revision.
- The Android widget and tile refresh on VPN state changes. A tap refreshes the control
  when the displayed action no longer applies. Notification permission is optional for VPN connections.
  Profile links open import confirmation. Android service start refusals after
  boot are recorded in Logcat.
- **Direct Peer.** The server indexes VPN addresses and IPv4 prefixes before
  checking the grant. Pair cards show announced and observed endpoints for both
  directions. Diagnostics distinguish the selected route from successful sending.
  Direct UDP verifies a 1280-byte inner packet and then searches for a larger
  working size. `peer_direct_udp_pmtu = false` in `[qeli]` disables only the search
  above the baseline, leaving TUN MTU and the main server tunnel unchanged.
- **Network recovery.** Main UDP tunnel PMTU adapts to RTT and WAN changes.
  Recordizer checks fragmentation and queue budgets against tunnel MTU. Roaming
  normalizes IPv4-mapped IPv6 addresses, and an unresponsive OBFS TCP carrier has a
  bounded timeout. Linux resumes automatic NDP proxying and deletes only routes it
  owns. REALITY logs an SNI/`target` mismatch after authentication without blocking
  the connection.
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
- **References and builds.** OpenAPI now documents administrative operations, TCP
  diagnostics, route preview/apply and delivery history. The MikroTik CHR guide
  covers startup, diagnostics and external firewalls. The
  [FPTN comparison](https://github.com/litvinovtd/qeli/blob/v0.8.7/docs/eng/reports/benchmarks/qeli_086_vs_fptn_046_2026-12-13.md)
  measures Qeli 0.8.6, not the final 0.8.7 build; batching A/B results also apply
  only to the builds identified in the report. Router CI installs QEMU without
  relying on the Microsoft repository.
- Updated `rustls` 0.23.48 with `ring`, `tikv-jemallocator` 0.8.0, `rand` 0.10.5,
  `env_logger` 0.11.13 and `ml-kem` 0.3.7, with refreshed embedded licenses.
  Windows, macOS and Android native cores were rebuilt for recorded intermediate
  snapshots. This does not qualify the final 0.8.7 package set.
