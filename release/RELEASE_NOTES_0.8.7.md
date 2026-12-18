# Qeli 0.8.7 Beta

[Русский](#русский) · [English](#english)

## Русский

В 0.8.7 можно изолировать клиентов разных VPN-профилей на одном сервере, менять часть настроек без перезапуска и видеть, какие параметры действительно загружены VPN-воркером. **Существующие конфиги 0.8.6 без новых ключей сохраняют прежнюю маршрутизацию.**

### Сервер и настройки

- **Изоляция профилей.** В панели откройте **Конфигурация → Общие настройки → Доступ между профилями**. В INI задайте `isolate_profiles = true` в секции `[server]`. Для отдельных пользователей можно разрешить обмен между профилями, например `inter_profile_allow = office/alice <-> backup/bob`. Обмен внутри одного профиля по-прежнему регулирует `client_to_client`. В новом шаблоне изоляция включена явно; существующие конфиги при обновлении не меняются.
- **Внешний фаервол.** `firewall = external` в `[server]` оставляет NAT и форвардинг хосту или маршрутизатору, например MikroTik CHR. Qeli по-прежнему поднимает IPv4, IPv6 или dual-stack TUN. По умолчанию остаётся `managed`. Для смены режима нужен полный перезапуск Qeli; внешние правила и обратные маршруты подготовьте заранее.
- **Резервы IPv4/IPv6 по профилям.** Резерв профиля имеет приоритет над статическим адресом аккаунта для соответствующего семейства. Новый адрес выдаётся при следующей авторизации, действующая сессия сохраняет прежний. Резервы, параметры DNS-прокси и часть лимитов можно менять без перезапуска воркера. Смена DNS-слушателя, подсети пула или настроек TUN всё ещё требует перезапуска.
- **DNS, DHCP, квоты и резервное копирование.** Если ответ DNS по UDP усечён, прокси повторяет запрос по TCP. DHCP и VPN согласуют выдачу адресов и сохраняют аренды. Новый аккаунт со старым логином не наследует счётчики трафика. Переносимый архив проверяется перед выдачей.

### Панель и API

- Обновлены формы, кнопки и диалоги в обеих темах. Язык и тему можно выбрать на экране входа или в боковом меню. В списке пользователей активные адреса сгруппированы по учётным записям.
- Журнал администратора показывает изменения «до / после» с маскировкой секретов, включая URL webhook в старых записях. Если администратор закрыл страницу после начала операции, журнал всё равно записывает её результат. Предупреждения о потерях учитывают последние 60 секунд, включая завершившиеся сессии; критические ошибки по таймеру не скрываются.
- Панель отличает рабочие настройки от сохранённых. В [справочнике API](https://litvinovtd.github.io/qeli/api/ru/) описаны применение настроек на ходу, ожидающий перезапуск, резервирование IP и диагностика обработки пакетов. Уведомления о состоянии VPN-воркера работают и без веб-панели. Для Telegram и webhook можно независимо настроить фильтры журналов по уровню и регулярному выражению.

### Транспорт и Direct Peer

- **Direct Peer:** в карточке пары видны объявленные и наблюдаемые адреса для каждого направления. Диагностика отличает выбор прямого маршрута от фактической отправки. Прямой UDP проверяет базовый внутренний пакет 1280 байт, затем ищет больший рабочий размер. `peer_direct_udp_pmtu = false` в `[qeli]` отключает только поиск выше базы, не меняя MTU TUN и туннель к серверу.
- **Переподключение:** при TCP- или UDP-переподключении сервер сохраняет старую сессию, пока совместимый клиент не подтвердит новую. Компактный ответ авторизации передаёт до 256 объявляемых маршрутов; списки, помещающиеся в стандартный формат, остаются доступны клиентам 0.8.6. Основной UDP-туннель повторно проверяет размер пакета при смене WAN.
- **TCP на Linux:** подходящие FakeTLS-профили с явным `Recordizer off` отправляют готовые записи группами без таймера ожидания. Для согласованного `opportunistic` есть отдельная опция `QELI_RECORDIZER_SOCKET_BATCH=1`, выключенная по умолчанию. Для TCP OBFS и OBFS-AWG с WebSocket-fronting и явным `Recordizer off` предусмотрена отдельная опция `QELI_OBFS_SOCKET_BATCH=1`, также выключенная по умолчанию. Режим `timed` не меняется. Лабораторные A/B-замеры относятся к указанным в отчёте сборкам, а не к итоговому комплекту.

### Клиенты и обновление

- **Windows и macOS:** меньше фоновых опросов в простое. Windows подтверждает сетевую очистку перед сменой профиля; macOS корректно обрабатывает отказ запуска через `launchd`.
- **Android и iOS:** Android обновляет плитку и виджет при смене состояния VPN и продолжает прерванную очистку диагностики. iOS подтверждает команды по системному статусу VPN и привязывает On Demand к активному профилю.
- **OpenWrt:** INI и правила фаервола применяются из одного снимка UCI. Прежние настройки сохраняются до подтверждения `procd`, а прерванный откат можно завершить.
- **Linux и Docker Compose:** штатный обновлятор проверяет готовность VPN после обновления и сохраняет возможность отката. Для Compose он сверяет конфигурацию и ID образа запущенного сервиса и отказывается от автоотката, если конфигурация изменилась во время обновления.

### Комплект и проверки

Linux amd64/arm64 — отдельные бинарники и `.deb`; Windows x64 — GUI и CLI; macOS — arm64 и x86_64; Android — подписанный APK; OpenWrt и Keenetic — готовые клиенты. Контрольные суммы — в `SHA256SUMS`.

Для комплекта прошёл [CI](https://github.com/litvinovtd/qeli/actions/runs/50178219890). На готовом Linux amd64-бинарнике пройдены **20 автоматизированных проверок**, включая IPv4/IPv6, DNS, MTU, совместимость с прежней версией и **100 TCP- и 100 UDP-переключений**. Это Beta: испытания на всех физических устройствах не завершены.

[Скоростные замеры Qeli 0.8.7 по 12 профилям](https://github.com/litvinovtd/qeli/blob/v0.8.7/docs/ru/reports/benchmarks/qeli_0.8.7_linux_amd64_throughput_68e200b1_2026-12-18.md): TCP P1/P4, предельная скорость UDP и потери для IPv4/IPv6 в обоих направлениях. Замеры выполнены на готовом Linux amd64-бинарнике этого комплекта (SHA-256 `68e200b1…`) и характеризуют испытанный стенд.

Docker-образ публикуется отдельно. Перед использованием `ghcr.io/litvinovtd/qeli:0.8.7` дождитесь успешной публикации образа.

## English

In 0.8.7 you can isolate clients on different VPN profiles hosted by the same server, change some settings without a restart, and see which settings the VPN worker has actually loaded. **Existing 0.8.6 configurations retain their routing behavior if none of the new keys are set.**

### Server and configuration

- **Profile isolation.** In the panel, open **Configuration → General settings → Inter-profile access**. In the INI file, set `isolate_profiles = true` under `[server]`. To allow specific accounts to communicate across profiles, add an exception such as `inter_profile_allow = office/alice <-> backup/bob`. Traffic within a single profile is still controlled by `client_to_client`. The new template explicitly enables isolation; upgrades do not change existing configurations.
- **External firewall.** Set `firewall = external` under `[server]` to leave NAT and forwarding to the host or router, such as MikroTik CHR. Qeli still brings up an IPv4, IPv6, or dual-stack TUN. The default remains `managed`. Changing modes requires a full Qeli restart; prepare external firewall rules and return routes beforehand.
- **Per-profile IPv4/IPv6 reservations.** A profile reservation takes precedence over the account’s static address for the corresponding address family. The new address takes effect at the next authorization, while the active session keeps its existing address. Reservations, DNS proxy settings, and some limits apply without a worker restart. Changing the DNS listener, pool subnet, or TUN settings still requires one.
- **DNS, DHCP, quotas, and backups.** The DNS proxy retries truncated UDP responses over TCP. DHCP and VPN coordinate address allocation and retain leases. A new account with a reused login does not inherit old traffic counters. Portable backup archives are checked before they are served.

### Web panel and API

- Forms, buttons, and dialogs have been updated in both themes. Language and theme are selectable on the sign-in screen or in the sidebar. The user list groups active addresses by account.
- The administrator journal shows before-and-after values with secrets masked, including webhook URLs in older entries. It still records the result of an operation that has already started if the administrator closes the page. Drop warnings cover the last 60 seconds, including ended sessions; critical errors do not disappear on that timer.
- The panel distinguishes running settings from saved settings. The [API reference](https://litvinovtd.github.io/qeli/api/) documents live configuration, pending restarts, IP reservations, and packet-path diagnostics. VPN worker availability alerts work with the web panel disabled. Telegram and webhook log filters can be configured independently by level and regular expression.

### Transport and Direct Peer

- **Direct Peer:** the pair view shows announced and observed addresses for each direction. Diagnostics distinguish a selected direct route from packets actually sent over it. Direct UDP verifies a 1280-byte inner packet first, then searches for a larger working size. Setting `peer_direct_udp_pmtu = false` under `[qeli]` disables only the probes above that baseline; it does not change the TUN MTU or the tunnel to the server.
- **Reconnecting:** on TCP or UDP reconnection, the server retains the old session until a compatible client confirms the new one. The compact authorization response carries up to 256 advertised routes; lists that fit the standard format are still available to 0.8.6 clients. The main UDP tunnel rechecks its packet size on WAN changes.
- **TCP on Linux:** eligible FakeTLS profiles with explicit Recordizer `off` group ready records without adding a wait timer. Negotiated `opportunistic` Recordizer batching is a separate opt-in, `QELI_RECORDIZER_SOCKET_BATCH=1`. TCP OBFS and OBFS-AWG with WebSocket fronting and explicit Recordizer `off` have their own default-off opt-in, `QELI_OBFS_SOCKET_BATCH=1`. The `timed` mode is unchanged. The lab A/B measurements apply to the builds named in the report, not this final package set.

### Clients and updates

- **Windows and macOS:** less background polling while idle. Windows confirms network cleanup before switching profiles; macOS handles a launch refusal from `launchd`.
- **Android and iOS:** Android refreshes the tile and widget on VPN state changes and resumes interrupted diagnostic cleanup. iOS confirms commands via system VPN status and binds On Demand to the active profile.
- **OpenWrt:** the INI and firewall rules are applied from the same UCI snapshot. The previous settings are kept until `procd` acknowledges the update, and interrupted rollbacks can be completed.
- **Linux and Docker Compose:** the supported updater checks VPN readiness after an update and retains a rollback path. For Compose it verifies the running service’s configuration and image ID, and refuses automatic rollback if the configuration changes mid-update.

### Downloads and verification

Linux amd64/arm64 standalone binaries and `.deb` packages; Windows x64 GUI and CLI; macOS arm64 and x86_64; signed Android APK; and ready-to-use OpenWrt and Keenetic clients. Checksums are in `SHA256SUMS`.

The [package CI passed](https://github.com/litvinovtd/qeli/actions/runs/50178219890). The packaged Linux amd64 binary passed **20 automated checks**, including IPv4/IPv6, DNS, MTU, legacy compatibility, and **100 TCP plus 100 UDP path switches**. This is a Beta: testing across all physical devices is not complete.

[Qeli 0.8.7 throughput results for all 12 profiles](https://github.com/litvinovtd/qeli/blob/v0.8.7/docs/eng/reports/benchmarks/qeli_0.8.7_linux_amd64_throughput_68e200b1_2026-12-18.md): TCP P1/P4, UDP throughput ceilings, and packet loss over IPv4 and IPv6 in both directions. These measurements describe the testbed and use the packaged Linux amd64 binary from this release (SHA-256 `68e200b1…`).

The Docker image is published separately. Wait for successful image publication before using `ghcr.io/litvinovtd/qeli:0.8.7`.
