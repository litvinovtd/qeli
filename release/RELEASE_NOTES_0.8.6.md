# Qeli 0.8.6 Beta

[English](#english) · [Русский](#русский)

## Русский

Qeli 0.8.6 добавляет экспериментальный **Direct Peer** для устройств и шлюзов локальных сетей в одном профиле. При включении режима на сервере и у обоих клиентов Qeli согласует прямой путь по уже выданным VPN-адресам. Настройка адресов партнёров вручную не требуется. Пока канал проверяется или недоступен, трафик идёт через сервер по тем же маршрутам TUN. По умолчанию Direct Peer выключен.

**Docker.** До первого стабильного выпуска тег `latest` следует за новейшим опубликованным предварительным релизом после проверки исходного коммита, архитектур и подписи образа. После первого стабильного выпуска `latest` следует за новейшим стабильным релизом. Чтобы закрепить эту версию, используйте `ghcr.io/litvinovtd/qeli:0.8.6`.

### Прямая связь и подсети за шлюзами

- **При обновлении:** для прямого TCP/UDP обновите сервер и оба клиента. У нового протокола нет расширения ALPN: версия и политика шифрования подтверждаются внутри TLS. Если хотя бы один участник использует прежний протокол, трафик продолжает идти через сервер.
- Обычный VPN-клиент может обращаться напрямую к частной IPv4-подсети за Linux-шлюзом. Сервер согласует разрешение по выданному VPN-адресу и маршруту учётной записи шлюза. Для старых клиентов пересылка в подсеть идёт через сервер.
- **Маскировка.** В 0.8.6 прямые соединения Direct Peer по UDP и TCP шифруются и используют собственный формат пакетов. Маскировка, настроенная для туннеля до сервера, на прямом пути не применяется.
- В режиме `auto` Qeli предпочитает проверенный UDP, затем проверенный TCP. В INI доступны `prefer_tcp`, `udp_only` и `tcp_only`. Для прямого канала можно выбрать AES-128-GCM, AES-256-GCM или ChaCha20-Poly1305. При несовместимых настройках или недоступности выбранного транспорта работает серверная пересылка.
- Штатные Linux amd64/arm64 и Android поддерживают прямые пути. Direct Peer включён в штатной DLL Windows x64 для GUI и CLI. При полном туннеле через Wintun и включённом kill switch разрешения Windows Firewall и WinDivert ограничены сокетами Qeli. При отказе в разрешении или при kill switch с фильтрацией по приложениям пара использует сервер. Нативные сборки macOS и iOS включают ядро Direct Peer. При включённом kill switch Qeli в macOS прямой трафик идёт через сервер. Поддержка OpenWrt и Keenetic зависит от архитектуры и рецепта. MIPS использует сервер. [Матрица платформ](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/ru/manuals/DIRECT-PEER.md#где-работает).
- Linux-шлюзы могут напрямую связывать частные IPv4-подсети. Для этого в
  веб-панели откройте **Конфигурация → нужный TUN-профиль → Маршрутизация**.
  При включённых **Маршрутизация клиент-клиент** и **Разрешить прямую связь
  между клиентами, включившими её** включите отдельный переключатель
  **Разрешить прямой доступ к IPv4-подсетям за шлюзами**. Он доступен
  в профилях IPv4 и dual-stack. В серверном INI ему соответствует
  `routing.peer_direct_lan = true` в секции `[profile:<имя>]`. Сохраните изменения
  и перезапустите обработчик VPN (**Применить и перезапустить** в панели).
  Сервер устанавливает маршруты пакетами с бюджетом 16 КиБ на учётную запись. Для прямого разрешения `PEER_LAN_V2` действует отдельный бюджет 4 КиБ, до 792 IPv4-префиксов на пару. `PEER_LAN_V1` используется в совместимой паре шлюзов, когда у каждого до восьми подходящих префиксов. Для более длинных списков и для связи VPN-клиента с подсетью за шлюзом применяется V2. При несовместимой версии Direct Peer или невозможности согласовать полное разрешение трафик идёт через сервер.
- В редакторах профилей Android, iOS, macOS, Windows, веб-панели и LuCI можно включить прямую связь и её продление в простое, если эти параметры поддерживает установленное ядро. Оба переключателя по умолчанию выключены. В Android, macOS, Windows и веб-панели они теперь выровнены. Для продления проверенной VPN-пары в простое включите `peer_direct_idle` на обоих клиентах и переподключитесь.
- Разрешение для подсетей продлевается в простое после проверки прямого пути. Qeli восстанавливает прямой путь после обрыва, переотправляет части согласования LAN V2, а неотправленные пакеты по возможности возвращает в серверный канал. Истечение или отзыв разрешения прекращает прямой обмен.
- В панели виден путь по каждому направлению, счётчики, действующие шифры и причины отказов. Администратор может временно перевести отдельную пару на сервер или запретить прямой обмен для учётной записи. Прямые байты не входят в счётчик серверной пересылки. Android пишет смену пути в журнал. Android и iOS показывают недавний прямой трафик в свойствах соединения.

### Восстановление соединения и интерфейс

- После смены WAN Linux-клиент возобновляет наблюдение UDP на активном пути. Метки прямых сокетов выбираются так, чтобы не задействовать чужие правила policy routing.
- На Linux Qeli проверяет новый сокет перед заменой остановившегося основного TCP при поддержке TCP resume. При смене сети общий UDP-транспорт может восстановить сессию обычным переподключением. Android удерживает одну физическую сеть на попытку подключения и отвергает устаревшие подтверждения переноса пути.
- Windows ждёт рабочий адрес и маршрут до сервера после потери связи и точнее сообщает ошибки Winsock. Журнал настройки адаптера больше не содержит прогресс PowerShell в CLIXML. Экземпляры Windows GUI в одном сеансе пользователя делят значок трея, из которого можно открыть окно и управлять соединением выбранного экземпляра. При уходе владельца значок переходит оставшемуся экземпляру.
- В macOS появился график трафика за 120 секунд и отдельное копирование IPv4/IPv6 туннеля. Windows показывает легенду графика одной строкой. Оба клиента аккуратнее обрабатывают временный IPv4 `169.254.x.x` при восстановлении пути.
- Обновлены зависимости Rust, Gradle и лицензионные пакеты.

- Android раньше отклоняет слишком большие записи зашифрованного хранилища профилей. Для поддерживаемых архитектур OpenWrt сборка проверяет наличие Direct Peer в закреплённых исходниках.

### API интеграций

В 0.8.6 появился API интеграций `/api/v1`. Для него можно выпускать токены
администратора, оператора VPN и мониторинга с необязательным сроком действия.
Токен мониторинга подходит для проверки готовности VPN и сбора метрик.
Пагинация списков пользователей и сессий необязательна: без `page` и `per_page`
ответ не разбивается на страницы. Условное изменение и удаление пользователя
проверяют ревизию. [Справочник HTTP API](https://litvinovtd.github.io/qeli/api/ru/).

### Панель и уведомления

- Раздел «Состояние» показывает потери UDP и TUN, список подключений выбранного
  профиля, TCP-метрики отдельных сокетов сессии и число прямых пар по свежим
  отчётам. В постраничном списке пар видны внешние IP и порты, а для каждого
  направления — время начала прямого пути по отчётам клиента. В таблицах есть фильтры и
  компактные меню действий. Обновлены русские и английские подписи.
- Мастер маршрутов подсетей показывает изменения до применения и проверяет, не
  изменились ли маршруты и учётные записи после просмотра плана.
- Журнал действий администратора помогает отследить изменения. История Telegram
  и webhook показывает время, получателя, событие и результат автоматических и
  тестовых отправок. Можно получать уведомления о недоступности и восстановлении
  обработчика VPN.

### Проверка

В обоих Windows GUI EXE и обоих CLI ZIP проверена штатная DLL с Direct Peer.
Автоматические тесты проверили оба переключателя, регистрацию обработчика и
правила UDP/TCP. Сквозной прогон с Wintun и WinDivert при включённом
kill switch ещё не выполнен.

На Linux-стенде все 528 пар подняли прямой UDP. В прогоне участвовали 33 шлюза, у каждого отдельный NAT и 24 подсети. При включённом kill switch переключение UDP → прямой TCP → сервер → UDP сохранило 33 интерфейса TUN и 528 прикладных TCP-соединений. В отчёте указаны сборка, условия и ограничения прогона. Этот результат относится к проверенному стенду и сборке.

В [матрице кандидата](https://github.com/litvinovtd/qeli/blob/v0.8.6/release/certification/0.8.6.json) пройдены все 20 автоматизированных Linux-проверок IPv4/IPv6. Ещё 21 физический сценарий остаётся открытым. Непроведённые физические проверки рекомендательны для Beta; выполненная проверка с обнаруженной регрессией блокирует выпуск.

[Предварительные замеры TCP P1/P4 по 12 профилям](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/ru/reports/RELEASE-086-TCP12-2026-12-10.md) выполнены на Linux amd64 `f4447ed9…`, не на публикуемом бинарнике. Медианная дельта **+0,65%** по 96 окнам и **−13,6%** в одном окне `udp-faketls-awg` (IPv6 download P4) относятся только к предварительной сборке. Чтобы судить о производительности релиза, этот сценарий нужно повторить на комплектном бинарнике; его SHA-256 указан в `SHA256SUMS`.

[Руководство Direct Peer](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/ru/manuals/DIRECT-PEER.md) · [Панель](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/ru/manuals/PANEL.md#состояние) · [Отчёт стенда](https://github.com/litvinovtd/qeli/blob/v0.8.6/release/lab-results/direct-peer-0.8.6.json) · [Полный changelog](https://github.com/litvinovtd/qeli/blob/v0.8.6/CHANGELOG.md)

## English

Qeli 0.8.6 adds experimental **Direct Peer** for devices and local network gateways on the same profile. When the server and both clients opt in, Qeli authorizes direct paths using their assigned VPN addresses. You can enable the feature without configuring individual peer addresses. Traffic uses server forwarding over the same TUN routes while a direct path is being verified or is unavailable. Direct Peer is off by default.

**Docker.** Until the first stable release, `latest` follows the newest published prerelease after verifying the source commit, architectures, and image signature. After the first stable release, `latest` follows the newest stable release. To pin this version, use `ghcr.io/litvinovtd/qeli:0.8.6`.

### Direct paths and subnets behind gateways

- **When upgrading:** update the server and both clients for direct TCP/UDP. The new protocol omits ALPN and confirms the version and cipher policy inside TLS. If any participant uses the previous protocol, traffic still goes through the server.
- A regular VPN client can connect directly to a private IPv4 subnet behind a Linux gateway. The server authorizes the assigned VPN address and the subnet registered to the gateway account. Older clients reach the subnet through the server.
- **Traffic masking.** In 0.8.6, Direct Peer encrypts direct UDP and TCP connections and uses its own packet format. The masking configured for the tunnel to the server does not apply to a direct path.
- In `auto` mode, Qeli prefers verified UDP, followed by verified TCP. The INI also supports `prefer_tcp`, `udp_only`, and `tcp_only`. Direct connections can use AES-128-GCM, AES-256-GCM, or ChaCha20-Poly1305. Server forwarding remains available when cipher policies differ or the selected transport is unavailable.
- Stock Linux amd64/arm64 and Android builds support direct paths. The stock Windows x64 DLL includes Direct Peer for GUI and CLI. With the full-tunnel Wintun kill switch, Windows Firewall and WinDivert permits are scoped to Qeli sockets. The pair uses server forwarding if a permit is denied or the kill switch is active with per-app filtering. macOS and iOS native recipes include the Direct Peer core. macOS uses the server when the Qeli kill switch is active. OpenWrt and Keenetic support depends on architecture and build recipe. MIPS uses server forwarding. [Platform matrix](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/eng/manuals/DIRECT-PEER.md#availability).
- Linux gateways can connect private IPv4 LANs directly. In the web panel, open
  **Config → the relevant TUN profile → Routing**. With **Client-to-client
  routing** and **Allow direct connections between consenting peers** on,
  enable the separate **Allow direct access to IPv4 subnets behind gateways** switch.
  It is available for IPv4 and dual-stack profiles. In the server INI, set
  `routing.peer_direct_lan = true` in the relevant `[profile:<name>]` section.
  Save and restart the VPN worker (**Apply & Restart** in the panel).
  The server batches route installation, with a 16 KiB budget per account. The separate `PEER_LAN_V2` grant budget is 4 KiB, up to 792 IPv4 prefixes across the pair. A compatible gateway pair uses `PEER_LAN_V1` when each gateway has at most eight eligible prefixes. Larger lists and VPN-client-to-subnet grants use V2. Traffic uses server forwarding if the Direct Peer versions are incompatible or the peers cannot negotiate a complete grant.
- Profile editors on Android, iOS, macOS, Windows, the web panel and LuCI expose Direct Peer and idle renewal when their core supports the options. Both switches are off by default. They are now aligned in Android, macOS, Windows and the web panel. Enable `peer_direct_idle` on both clients and reconnect to keep a verified VPN pair authorized while idle.
- Gateways renew subnet grants while idle after verifying a direct path. Qeli recovers direct paths after an outage, retries LAN V2 grant parts, and returns unsent packets to the server path when possible. Expiry or revocation ends direct exchange.
- The panel shows each direction's reported path, counters, ciphers, and refusal reasons. Administrators can pause a pair or require server forwarding for an account. Direct bytes are excluded from server forwarding totals. Android logs direct path transitions. Android and iOS show recent direct traffic in connection properties.

### Recovery and desktop clients

- After Linux WAN handover, endpoint observation resumes on the active UDP path. Direct socket marks are selected to avoid unrelated policy routes.
- On Linux, Qeli verifies a new socket before replacing a stalled main TCP connection when TCP resume is supported. The shared UDP transport can reconnect after a physical network change. Android binds a connection attempt to one physical network and rejects stale path commits.
- Windows waits for a usable address and route to the server after a path loss and reports the failing Winsock stage. Adapter sharing logs omit PowerShell CLIXML progress. Windows GUI instances in the same user session share a tray icon, with controls for opening, connecting, and disconnecting individual instances. Another instance takes over the icon when its owner exits.
- macOS adds a 120-second traffic graph and copyable IPv4/IPv6 tunnel addresses. The Windows chart legend fits on one line. Both clients handle temporary `169.254.x.x` IPv4 addresses during path recovery.
- Rust dependencies, Gradle, and license bundles were updated.

- Android rejects oversized encrypted profile records earlier. For supported OpenWrt targets, the build checks that the pinned source includes Direct Peer.

### Integration API

Qeli 0.8.6 introduces the `/api/v1` integration API. It supports administrator,
VPN operator and monitoring tokens with optional expiry. Monitoring access
covers VPN readiness and metrics. Pagination is optional for user and session
lists: leave out both `page` and `per_page` to get an unpaginated response.
Conditional user edits and deletions check the record revision.
[HTTP API reference](https://litvinovtd.github.io/qeli/api/).

### Panel and notifications

- Status shows UDP and TUN drops, active sessions for the selected profile and
  TCP socket metrics for each session. Status counts direct pairs from fresh
  reports and shows their external endpoints and directional direct-path start
  times in a paginated list. Tables add filters and compact action
  menus. English and Russian labels were updated.
- The subnet route planner previews changes and checks whether routes or
  accounts changed before applying the plan.
- The administrative action log records changes. Telegram and webhook delivery
  history shows the time, recipient, event and outcome of automatic and test
  sends. Notifications can report when the VPN worker goes down or recovers.

### Validation

Both Windows GUI EXEs and both CLI ZIPs were verified to contain the stock DLL
with Direct Peer. Automated tests covered both switches, callback registration
and UDP/TCP rules. An end-to-end Wintun and WinDivert run with the kill switch
enabled is still pending.

The Linux lab used 33 gateways, each behind a separate NAT and routing 24 subnets. All 528 pairs reached direct UDP. With the kill switch enabled, the UDP → direct TCP → server → UDP cycle preserved 33 TUN interfaces and all 528 application TCP connections. The report identifies the tested build and conditions.

All 20 automated Linux IPv4/IPv6 checks passed in the [candidate matrix](https://github.com/litvinovtd/qeli/blob/v0.8.6/release/certification/0.8.6.json). Another 21 physical scenarios remain pending. Pending physical checks are advisory for Beta; a regression found by an executed check blocks release.

[Exploratory TCP P1/P4 measurements across 12 profiles](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/eng/reports/RELEASE-086-TCP12-2026-12-10.md) used Linux amd64 `f4447ed9…`, not the packaged binary. The **+0.65%** median across 96 windows and the **−13.6%** result in one `udp-faketls-awg` window (IPv6 download P4) apply only to the exploratory build. Repeat that scenario on the packaged binary before drawing release performance conclusions; the release `SHA256SUMS` lists its SHA-256.

[Direct Peer guide](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/eng/manuals/DIRECT-PEER.md) · [Panel](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/eng/manuals/PANEL.md#status) · [Lab results](https://github.com/litvinovtd/qeli/blob/v0.8.6/release/lab-results/direct-peer-0.8.6.json) · [Full changelog](https://github.com/litvinovtd/qeli/blob/v0.8.6/CHANGELOG.md#english-changelog)
