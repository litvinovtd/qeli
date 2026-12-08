# Qeli 0.8.6 Beta

[English](#english) · [Русский](#русский)

## Русский

Qeli 0.8.6 добавляет экспериментальный **Direct Peer** для устройств и офисных шлюзов одного профиля. При включении режима на сервере и у обоих клиентов Qeli согласует прямой путь по уже выданным VPN-адресам. Настройка адресов партнёров вручную не требуется. Пока канал проверяется или недоступен, трафик идёт через сервер по тем же маршрутам TUN. По умолчанию Direct Peer выключен.

### Прямая связь и офисные сети

- В режиме `auto` Qeli предпочитает проверенный UDP, затем проверенный TCP. В INI доступны `prefer_tcp`, `udp_only` и `tcp_only`. Для прямого канала можно выбрать AES-128-GCM, AES-256-GCM или ChaCha20-Poly1305. При несовместимых настройках или недоступности выбранного транспорта работает серверная пересылка.
- Штатные Linux amd64/arm64 и Android поддерживают прямые пути. Нативные сборки macOS и iOS включают ядро Direct Peer. При включённом kill switch Qeli в macOS прямой трафик идёт через сервер. Поддерживаемые сборки OpenWrt и Keenetic зависят от архитектуры и рецепта. Штатные Windows и MIPS используют серверную пересылку. [Матрица платформ](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/ru/manuals/DIRECT-PEER.md#где-работает).
- Linux-шлюзы могут напрямую связывать частные IPv4-подсети. Сервер устанавливает маршруты пакетами с бюджетом 16 КиБ на учётную запись. Для прямого разрешения `PEER_LAN_V2` действует отдельный бюджет 4 КиБ, до 792 IPv4-префиксов на пару. Старые шлюзы сохраняют `PEER_LAN_V1` для коротких списков. Если полный список не согласован, трафик этой пары идёт через сервер.
- Подтверждённое офисное разрешение продлевается в простое. Qeli восстанавливает прямой путь после обрыва, переотправляет части согласования LAN V2, а неотправленные пакеты по возможности возвращает в серверный канал. Истечение или отзыв разрешения прекращает прямой обмен.
- В панели виден путь по каждому направлению, счётчики, действующие шифры и причины отказов. Администратор может временно перевести отдельную пару на сервер или запретить прямой обмен для учётной записи. Прямые байты не входят в счётчик серверной пересылки. Android показывает смену пути в журнале.

### Восстановление соединения и интерфейс

- На Linux Qeli проверяет новый сокет перед заменой остановившегося основного TCP при поддержке TCP resume. При смене сети общий UDP-транспорт может восстановить сессию обычным переподключением. Android удерживает одну физическую сеть на попытку подключения и отвергает устаревшие подтверждения переноса пути.
- Windows ждёт рабочий адрес и маршрут до сервера после потери связи и точнее сообщает ошибки Winsock. Журнал настройки адаптера больше не содержит прогресс PowerShell в CLIXML. Экземпляры Windows GUI в одном сеансе пользователя делят значок трея, из которого можно открыть окно и управлять соединением выбранного экземпляра. При уходе владельца значок переходит оставшемуся экземпляру.
- В macOS появился график трафика за 120 секунд и отдельное копирование IPv4/IPv6 туннеля. Windows показывает легенду графика одной строкой. Оба клиента аккуратнее обрабатывают временный IPv4 `169.254.x.x` при восстановлении пути.
- Обновлены зависимости Rust, Gradle и лицензионные пакеты. В Docker до первого стабильного выпуска `latest` следует за новейшей опубликованной prerelease. После появления stable он выбирает новейшую стабильную версию. Перед переключением проверяются исходный коммит, архитектуры и подпись образа.

### API интеграций

Версионированный `/api/v1` позволяет интеграциям читать состояние сервера и управлять настройками и пользователями с правами администратора. Именованные токены выдаются и отзываются через панель или CLI. В каталоге методов есть поиск и готовые Bash-запросы. [Руководство по API](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/ru/manuals/PANEL.md#api-для-интеграций-и-токены-администратора).

### Проверка

На Linux-стенде с отдельным NAT на офис, 33 шлюзами и 24 подсетями на шлюз все 528 пар подняли прямой UDP. При включённом kill switch переключение UDP → прямой TCP → сервер → UDP сохранило 33 интерфейса TUN и 528 прикладных TCP-соединений. В отчёте указаны сборка, условия и ограничения прогона. Этот результат относится к проверенному стенду и сборке.

[Руководство Direct Peer](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/ru/manuals/DIRECT-PEER.md) · [Панель](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/ru/manuals/PANEL.md#состояние-транспорта-transport-health) · [Отчёт стенда](https://github.com/litvinovtd/qeli/blob/v0.8.6/release/lab-results/direct-peer-0.8.6.json) · [Полный changelog](https://github.com/litvinovtd/qeli/blob/v0.8.6/CHANGELOG.md)

## English

Qeli 0.8.6 adds experimental **Direct Peer** for devices and office gateways on the same profile. When the server and both clients opt in, Qeli authorizes direct paths using their assigned VPN addresses. You can enable the feature without configuring individual peer addresses. Traffic uses server forwarding over the same TUN routes while a direct path is being verified or is unavailable. Direct Peer is off by default.

### Direct paths and office networks

- In `auto` mode, Qeli prefers verified UDP, followed by verified TCP. The INI also supports `prefer_tcp`, `udp_only`, and `tcp_only`. Direct connections can use AES-128-GCM, AES-256-GCM, or ChaCha20-Poly1305. Server forwarding remains available when cipher policies differ or the selected transport is unavailable.
- Stock Linux amd64/arm64 and Android builds support direct paths. macOS and iOS native recipes include the Direct Peer core. With the Qeli kill switch enabled on macOS, peer traffic uses server forwarding. OpenWrt and Keenetic support depends on the architecture and build recipe. Stock Windows and MIPS use server forwarding. [Platform matrix](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/eng/manuals/DIRECT-PEER.md#availability).
- Linux gateways can connect private IPv4 LANs directly. The server batches route installation, with a 16 KiB budget per account. The separate `PEER_LAN_V2` grant budget is 4 KiB, up to 792 IPv4 prefixes across the pair. Older gateways use `PEER_LAN_V1` for short lists. If the full list cannot be negotiated, the pair uses server forwarding.
- Verified office links renew their grants while idle. Qeli recovers direct paths after an outage, retries LAN V2 grant parts, and returns unsent packets to the server path when possible. Expiry or revocation ends direct exchange.
- The panel shows each direction's reported path, counters, ciphers, and refusal reasons. Administrators can pause a pair or require server forwarding for an account. Direct bytes are excluded from server forwarding totals. Android logs direct path transitions.

### Recovery and desktop clients

- On Linux, Qeli verifies a new socket before replacing a stalled main TCP connection when TCP resume is supported. The shared UDP transport can reconnect after a physical network change. Android binds a connection attempt to one physical network and rejects stale path commits.
- Windows waits for a usable address and route to the server after a path loss and reports the failing Winsock stage. Adapter sharing logs omit PowerShell CLIXML progress. Windows GUI instances in the same user session share a tray icon, with controls for opening, connecting, and disconnecting individual instances. Another instance takes over the icon when its owner exits.
- macOS adds a 120-second traffic graph and copyable IPv4/IPv6 tunnel addresses. The Windows chart legend fits on one line. Both clients handle temporary `169.254.x.x` IPv4 addresses during path recovery.
- Rust dependencies, Gradle, and license bundles were updated. Docker `latest` follows the newest published prerelease until the first stable release, then follows the newest stable release. Promotion verifies the source commit, architectures, and image signature.

### Integration API

The versioned `/api/v1` lets integrations read server status and manage configuration and users with administrator access. Issue and revoke named tokens from the panel or CLI. The method catalog includes search and copyable Bash requests. [API guide](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/eng/manuals/PANEL.md#integration-api-and-administrator-tokens).

### Validation

The Linux lab used a separate NAT for every office, 33 gateways, and 24 subnets per gateway. All 528 pairs reached direct UDP. With the kill switch enabled, the UDP → direct TCP → server → UDP cycle preserved 33 TUN interfaces and all 528 application TCP connections. The report identifies the tested build and conditions.

[Direct Peer guide](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/eng/manuals/DIRECT-PEER.md) · [Panel](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/eng/manuals/PANEL.md#transport-health) · [Lab results](https://github.com/litvinovtd/qeli/blob/v0.8.6/release/lab-results/direct-peer-0.8.6.json) · [Full changelog](https://github.com/litvinovtd/qeli/blob/v0.8.6/CHANGELOG.md#english-changelog)
