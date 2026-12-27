# Qeli 0.8.8 Beta

[Русский](#русский) · [English](#english)

## Русский

0.8.8 обновляет UDP, PMTU, восстановление соединений и рабочие сценарии панели.
Появилась необязательная локальная история статистики; учёт трафика и квоты
остаются независимыми от неё.

### Транспорт и восстановление

- Сервер распределяет трафик TCP-туннеля по очередям TUN с привязкой к
  внутреннему потоку. При подключении и восстановлении каналов multipath
  эта привязка сохраняется. На Linux клиент TCP MUX при нехватке буферов
  повторяет запрос по порядку, ожидая не более 2 мс на остаток записи.
  Результат виден в `stats.tcp_downlink_pool`.
- Клиенты повторно используют буферы TUN. Сервер передаёт целые пакеты
  Recordizer в TUN без лишних копий. Сокращено копирование WebSocket-кадров в OBFS.
- В UDP PACKET_MUX с фрагментацией и `opportunistic` клиент учитывает всплески
  крупных пакетов между пачками. В панели «Адаптивная вероятность» сохраняет
  ручное значение при переключении в редакторе. В INI для авто уберите
  `obf.recordizer.record.full_probability`: явное `0.72` тоже фиксирует вероятность.
- Автонастройка приёма UDP начинает с запроса 2 МиБ на сервере и 4 МиБ на
  клиенте. Рост учитывает задержку относительно срока таймера, на сервере
  также заполнение очереди и локальные потери. Фактический размер зависит от ОС.

- Клиентский UDP Recordizer поддерживает прогресс и истечение частичных сборок.
  Целый одиночный MUX-пакет передаётся в том же буфере; фрагменты и несколько
  кадров используют общий проверяющий декодер. `QELI_UDP_RX_INPLACE=0` — переменная
  окружения для сравнения с прежним приёмом, не новый ключ INI.
- При старте автоматический внутренний MTU PACKET_MUX учитывает подтверждённую
  вместимость пути. Явный MTU не переопределяется; сохраняются минимумы 1280 для
  IPv6 и 576 для IPv4. Последующие переключения пути и DATA_FRAG без MUX не
  перестраивают внутренний интерфейс. Новые UDP-профили «Быстрого старта» и
  поставляемый multiprofile-пример используют MTU 1380; старые INI не переписываются.
- Linux-клиенты ограничивают автоматический рост UDP-очередей общим бюджетом
  процесса и, при доступной безопасной tmpfs-аренде, процессов того же UID.
  При недоступности аренды остаётся локальный лимит. Наблюдаемые дропы ядра
  допускают повтор роста после освобождения памяти; явные и нулевые размеры
  сохраняют прежний смысл. Это не гарантия отсутствия потерь и не изменение
  глобальных sysctl или серверного распределения памяти.
- Linux-сервер использует пакетный приём `recvmmsg` и отправку готовых пачек
  через `sendmmsg`, переиспользует состояние обработки и распределяет пакеты
  между писателями TUN. Ограничены размер работы за итерацию и всплески
  отправки; при backpressure ожидается готовность сокета.
- Серверный и клиентский UDP GSO объединяют отправку уже готовых QUIC-датаграмм
  совместимых размеров, в том числе с коротким последним сегментом; подключённые
  клиентские сокеты также используют GSO. Границы датаграмм сохраняются,
  обычная отправка остаётся резервом. Ошибки размера включают ограниченный
  backoff и повторную проверку GSO; ошибки приёма — ограниченные повторы.
- TUN-read и UDP receive/write возвращают буферы в пулы пачками; компактные
  TUN-слоты согласованы с пределом записи. Клиентский UDP Recordizer повторно
  использует выходные буферы и завершает готовую opportunistic-пачку без ожидания
  новых пакетов. Снижение PMTU пересчитывает envelope и фрагментацию очереди
  с сохранением идентификаторов пакетов.
- Полная Linux-сборка переиспользует уже подключённый `ring` для серверного
  SHA-256 в генерации nonce и ChaCha20-Poly1305 seal/open, включая Linux UDP.
  Это смена реализации существующих операций, не алгоритма или формата пакета.
  В штатных standalone OpenWrt/Keenetic aarch64 отдельно включён
  `native-record-aead`; остальные минимальные клиенты и другие платформы
  сохраняют свои поддерживаемые backend. Обычная Cargo/SDK-сборка не включает
  этот флаг автоматически.
- PMTU определяется отдельно для каждого направления. Сохраняются сведения
  ядра из первой отправки, периодических проб и асинхронных ошибок приёма.
  Подтверждённый ядром потолок действует на том же физическом пути до его
  смены. Если после `EMSGSIZE` достоверного значения MTU нет, временное
  снижение снимается только успешными пробами. Ручной размер — верхняя
  граница, не обход PMTU.
- UDP-handover вынесен из основного цикла; TCP/UDP используют общую логику
  подключения к альтернативным адресам с единым сроком, включающим платформенную
  привязку сокета и её подтверждение. Исправлены владение дескриптором и отмена
  socket-protect, включая поздние ответы. На Android после не менее
  30 секунд с выключенным экраном проверяется VPN-шлюз через текущий туннель.
  Два таймаута от ранее отвечавшего шлюза запускают обычное восстановление;
  недоступный ICMP сам по себе не вызывает реконнект.
- Уменьшено потребление стека IPC и перечитывания пользователей/групп;
  добавлена проверка настоящего управляющего сокета на обычном стеке Tokio.
  Остановка воркера не ждёт бесконечно блокировку запуска hooks, сохраняя
  проверку владения группой процессов перед сигналом.

### Панель и API

- Страница **Статистика** разделяет отчёты по пользователям и профилям.
  Доступны выбранные аккаунты, календарный месяц и даты до 730 дней, детализация
  по периодам, сортировка, страницы и CSV всего подходящего отчёта. Профильный
  отчёт считает записанные завершённые сессии по времени окончания, не живой
  трафик. Отсутствие наблюдений не показывается как ноль; CSV ограничен
  100 000 строками и 16 МиБ без частичной выгрузки.
- Часовой пояс отчётов — фиксированное смещение UTC от −12:00 до +14:00
  с шагом 15 минут. Новые 15-минутные наблюдения уточняют календарные границы;
  старые суточные итоги доступны как **Архив UTC**, без приблизительного
  переноса в другой пояс. График и таблица группируются независимо, обновление
  использует общий интервал панели и сохраняет зафиксированное окно выгрузки.
- В **Пользователи → редактирование → Ограничения** добавлены недельные окна
  входа и временная блокировка. На сервере это один JSON-параметр `access_schedule`
  секции `[user:имя]`: `mode`, `utc_offset_minutes`, `windows`, необязательные
  `blocked_until` (вход разрешён с этого момента), `allowed_until` (с этого
  момента вход закрыт), пара `pause_from`/`pause_until` для разовой паузы и
  `disconnect_active`. Сервер сначала проверяет даты в Unix-секундах UTC,
  затем недельные окна. Правила действуют для TCP и UDP по часам сервера.
  По умолчанию активные сессии не отключаются по расписанию; это
  отдельный флаг. Политика входа не зависит от часового пояса отчётов.
- **Завершить сессии** отключает все устройства пользователя в выбранном
  профиле. Панель по умолчанию разрешает повторное подключение. Во втором
  режиме совместимый клиент ждёт ручного запуска. В API для разрешения
  повторов передайте `reconnect_allowed: true` в `POST /api/v1/clients/{username}/kick`;
  без поля сохраняется прежний запрет повторов. Чтобы запретить сам вход,
  отдельно отключите учётную запись.
- Для токена администратора доступны пять методов чтения:
  `GET /api/v1/statistics/users`, `GET /api/v1/statistics/users/export`,
  `GET /api/v1/statistics/profiles`, `GET /api/v1/statistics/profiles/export` и
  `GET /api/v1/statistics/sessions/{username}`. CSV возвращается в JSON-поле `csv`.
  Для следующих страниц и выгрузки сохраняйте `until` и `utc_offset_minutes`.
  Если отчёт по пользователям вернул `snapshot`, передавайте его с теми же
  фильтрами, группировками и сортировкой. Срез доступен до 15 минут. При
  `snapshot_expired: true` заново запросите и проверьте отчёт перед выгрузкой.
  Примеры и пределы есть в руководстве панели и OpenAPI RU/EN.
- Новый компактный дашборд: сводка CPU/RAM/диска, переключаемые графики
  VPN/WAN/ресурсов, таблицы профилей, входящих, исходящих подключений и Direct
  Peer. Выбирается профиль с активными прямыми парами; ручной выбор сохраняется.
  Время запуска службы отделено от аптайма хоста.
- Единые таблицы, вкладки, бейджи, формы, диалоги и SVG-кнопки удаления/закрытия
  в обеих темах. Фильтры, сортировка и страницы сохраняются в рамках вкладки
  браузера. Общий механизм защищает черновики и отменяет устаревшие чтения.
- Опрос 5/10/15/30/60 секунд без дублирования хедера и дашборда. Записи
  ограничены по времени и не повторяются автоматически. Ошибки видны поверх
  диалогов; неизвестные данные не показываются как актуальный ноль.
  Сохранённый трафик доступен при недоступности воркера.
- Диагностика настроек показывает готовность VPN, хранилища и фактическую
  проверку прав полного перезапуска с временем и кэшем. Неопределённый
  результат не равен отказу; права не выдаются автоматически.
- Улучшены массовые операции, ревизии индивидуальных лимитов скорости,
  защита от повторного Kick и устаревших снимков. Backup имеет проверку размера
  и диагностируемое скачивание/восстановление. Сохранённые и подтверждённые
  активные ключи различаются; неподтверждённая ротация блокирует копирование.
- Быстрый старт позволяет выбрать основной порт 1–65535 с проверкой конфликтов.
  Формы и диагностика показывают только применимые поля; статус отражает
  запущенную конфигурацию, не переписывая сохранённый INI.
- OpenAPI RU/EN уточняет частичные ответы панели, возраст снимков, диагностику,
  историю, ревизии, минимальные права и условный перезапуск. Форматы API v1 сохранены.

### История статистики и эксплуатация

- SQLite-история выключена по умолчанию. При включении сохраняются нагрузка,
  агрегаты метрик и учтённого трафика, итоговые байты завершённых сессий с
  настраиваемыми сроками хранения. Отключение записи сохраняет старую историю.
  Это диагностическая телеметрия, не биллинг и не замена учёта квот.
- Графики предлагают 5/15 минут, 1/6/24 часа, средние значения, пики и пропуски.
  Мышь, касание и стрелки выбирают замер с датой и временем. История пользователя
  поддерживает до 730 дней; неполная запись сессий и перерывы показываются явно.
- Размер базы по умолчанию 256 МиБ (`QELI_STATISTICS_MAX_MIB`: 16–4096).
  Учтены запас диска 64 МиБ, WAL 32 МиБ и постепенное освобождение страниц.
- В **Настройки → Резервные копии** можно добавить согласованный снимок
  SQLite к архиву и независимо выбрать его восстановление. По умолчанию
  обе опции выключены. Панель проверяет архив до подтверждения. При импорте
  статистика **заменяется**, а не объединяется; настройки записи и квоты
  сохраняются. Для больших баз доступна [отдельная копия](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/ru/manuals/PANEL.md).
  История конфигурации и предпросмотр отката находятся на вкладке «Восстановление».
- Перечитывание пользователей и групп выполняется вне рабочих потоков с
  ограничением файла пользователей 16 МиБ. Журнал DHCP пишется вне блокировки
  пула с откатом при ошибке; улучшены индексы сессий/префиксов, владение
  сокетами кандидатов и ограничение снимков IPC.
- `QELI_USAGE_FILE` задаёт единый абсолютный путь авторитетного учёта для
  supervisor, воркеров, CLI и backup. Перенос выполняется при остановленной
  службе с сохранением счётчиков и квот; [инструкция](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/ru/manuals/OPERATIONS.md).
- DNS без явного адреса следует за TUN-адресом профиля. NAT различает
  автоматический интерфейс и явный `if:eth0`. Установочный шаблон оставляет
  `firewall = managed`, `isolate_profiles = false`, исключение
  `inter_profile_allow` показано в комментарии. Существующие INI не меняются.

### Клиенты и зависимости

- Windows и macOS сохраняют ID и параметры транспорта при редактировании,
  избегают неоднозначного выбора профиля службы. Windows CLI проверяет
  конфигурацию до обращения к службе. На OpenWrt проверка выполняется
  до изменения firewall и замены действующего INI.
- На Android и iOS исправлены выбор активного профиля при восстановлении
  копии и диагностика подключения. Пустой список приложений в режиме
  `include`/`exclude` на Android отклоняется. iOS сохраняет параметры
  фильтра при правках и предупреждает, что он не применяется.

- Android JNI переведён на новый интерфейс библиотеки; совместимость REALTLS
  и схема подписей Direct Peer сохранены. Тест импорта проверяет настоящий
  диалог на языке Activity, независимо от активного окна SystemUI.
- Windows GUI использует системный Consolas в журнале. Необработанная ошибка
  UI показывает не более одного окна Qeli; аварийное завершение и диагностика сохранены.
- Обновлены зависимости, musl-сборка UDP и оригинальные лицензии.
  `rusqlite 0.44.0` / `libsqlite3-sys 0.41.0` включают исправленную SQLite для
  RUSTSEC-2026-0459; проверяемые преобразования счётчиков сохранены.
  Рецепты нативных ядер и APK используют закреплённые инструменты VM302.
  Обновлены Tokio 1.55.0, libc 0.2.192, socket2 0.6.7 и regex 1.13.2;
  согласованы основной и fuzz lock-файлы. В Android обновлены Core/Core-ktx
  1.20.0, Gradle 9.9.4 и тестовый org.json 20261213, хэши Maven и лицензии.
  Исправлена компиляция host-тестов учёта без серверной статистики в client-only
  конфигурациях; серверная запись истории не отключена.

### Проверки и ограничения Beta

В [сравнении на Linux amd64](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/ru/reports/benchmarks/qeli_dev_linux_amd64_core_355321ba_2026-12-21.md)
при смешанной нагрузке 2000 Мбит/с доставленная скорость выросла с 1545,1 до
1998,4 Мбит/с на отдаче и с 1379,8 до 1994,8 Мбит/с на скачивании. Замер
относится к коммиту `355321ba` на одном стенде, а не к итоговым файлам 0.8.8.
Последующие изменения ядра не позволяют автоматически перенести эти цифры.

**Замеры релизного Linux amd64-бинарника.** [Результаты 0.8.8 по 12 профилям](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/ru/reports/benchmarks/qeli_0.8.8_linux_amd64_throughput_1a2d1782_2026-12-27.md) ·
[Сравнение с 0.8.7](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/ru/reports/benchmarks/qeli_0.8.8_vs_0.8.7_linux_amd64_2026-12-27.md).

На одном стенде с Recordizer `required/opportunistic` скорость выросла в 84 из 96
TCP-замеров, а UDP-потолок при потерях до 1% — в 33 из 48 сочетаний.
На четырёх UDP-транспортах медианный прирост скорости TCP составил 84,6% для P1
и 79,9% для P4. У `udp-faketls-awg` на IPv4 download подтверждённая UDP-нагрузка
выросла с 1000 до 2000 Мбит/с. У `tcp-reality-tls` скорость TCP снизилась в 7 из 8
замеров. Это результаты одиночных профилей, а не смешанной нагрузки.

Direct Peer экспериментальный и выключен по умолчанию. Сборки и Linux-проверки
не заменяют физические сценарии Windows, Apple, Android и роутеров. Сквозная
квалификация Wintun/WinDivert с kill switch этим текстом не объявляется.
Mesh-документ — план, не готовая новая функция. Результаты итогового комплекта
фиксируются отдельно в матрице сертификации; описание не является evidence PASS.

[Полный список изменений](https://github.com/litvinovtd/qeli/blob/v0.8.8/CHANGELOG.md).

## English

0.8.8 updates UDP, PMTU, recovery and web-panel workflows. Optional local statistics
history is new; live traffic accounting and quotas remain independent of it.

### Transport and recovery

- The server distributes TCP tunnel traffic across TUN queues by inner flow.
  Affinity survives multipath joins and recovery. If buffers run out on Linux,
  the TCP MUX client retries in order, waiting up to 2 ms for the remainder
  of the record. Inspect `stats.tcp_downlink_pool` for the outcome.
- Clients reuse TUN buffers. The server hands whole Recordizer packets to TUN
  without redundant copies. OBFS WebSocket processing also needs fewer copies.
- With fragmentation and `opportunistic` UDP PACKET_MUX, clients account for
  bursts of large packets across batches. Toggling adaptive probability in
  the panel retains the manual draft. Omit `obf.recordizer.record.full_probability`
  in INI to select automatic mode: even an explicit `0.72` fixes the probability.
- Automatic UDP receive buffering starts by requesting 2 MiB on servers and
  4 MiB on clients. Growth considers lateness relative to the scheduled tick
  and, on servers, queue occupancy and local drops. Actual sizes depend on the OS.

- Client UDP Recordizer retains progress and expiry of partial assemblies.
  One whole MUX packet reuses its receive buffer; fragments and multiple frames
  use the general validating decoder. `QELI_UDP_RX_INPLACE=0` is a process
  environment switch for comparison with the previous receive path, not an INI key.
- At startup automatic inner PACKET_MUX MTU considers the confirmed path capacity.
  Explicit MTU is not overridden; the IPv6 1280-byte and IPv4 576-byte floors remain.
  Later path switches and DATA_FRAG without MUX do not rebuild the inner interface.
  New UDP Quick Start profiles and the shipped multiprofile example use MTU 1380;
  existing INI files are not rewritten.
- Linux clients bound automatic UDP queue growth by a process-wide budget and,
  when a trusted tmpfs lease is available, by other processes under the same UID.
  Without a lease, the local limit remains. Observed kernel drops allow growth
  to be retried after memory is freed; explicit and zero sizes keep their meaning.
  This neither guarantees loss-free operation nor changes global sysctls or the
  server's memory distribution policy.
- The Linux server uses `recvmmsg` batch reception and sends ready batches
  through `sendmmsg`, reuses processing state and distributes packets across
  TUN writers. Per-iteration work and send bursts are bounded; backpressure
  waits for socket readiness.
- Server/client UDP GSO batches already complete QUIC datagrams of compatible
  sizes, including a short final segment; connected client sockets also use
  GSO. Datagram boundaries are preserved and regular sends remain a fallback.
  Size errors activate bounded backoff and GSO rechecks; receive errors have
  bounded retries.
- TUN-read and UDP receive/write paths return buffers to pools in batches;
  compact TUN slots match the record limit. The client UDP Recordizer reuses
  output buffers and finishes ready opportunistic batches without waiting
  for more packets. Lowering PMTU recalculates queued envelopes and
  fragmentation while preserving packet identifiers.
- Full Linux builds reuse the already linked `ring` backend for server SHA-256
  during nonce generation and ChaCha20-Poly1305 seal/open, including Linux UDP.
  This changes the implementation of existing operations, not the algorithm or
  packet format. Standard standalone aarch64 OpenWrt/Keenetic builds separately
  enable `native-record-aead`; other minimal clients and other platforms keep
  supported backends. Ordinary Cargo/SDK builds do not enable this flag automatically.
- PMTU is determined separately in each direction. Kernel evidence from initial
  sends, periodic probes and asynchronous receive errors is retained. A confirmed
  ceiling remains in force until the physical path changes. After `EMSGSIZE`
  without credible MTU evidence, only successful probes lift a temporary
  reduction. A manual size is an upper bound, not a way to bypass PMTU.
- UDP handover is separated from the main loop; TCP/UDP share alternative-address
  dialing under one deadline, including platform socket binding and its
  acknowledgement. Corrected descriptor ownership and socket-protect cancellation,
  including late replies. After at least 30 seconds with
  the screen off, Android checks the VPN gateway through the current tunnel.
  Two timeouts from a previously responsive gateway trigger normal recovery;
  unavailable ICMP alone does not cause a reconnect.
- Reduced stack use for IPC and users/group reload; added an actual control-socket
  check on a normal Tokio stack. Worker shutdown does not wait indefinitely for
  the hook-spawn lock and retains process-group ownership checks before signalling.

### Panel and API

- The **Statistics** page separates user and profile reports. It supports selected
  accounts, calendar months and dates up to 730 days, detailed period grouping,
  sorting, pages and CSV of the complete matching report. Profile reports count
  recorded completed sessions by end time, not live traffic. Missing observations
  are not shown as zero; CSV is bounded to 100,000 rows and 16 MiB without partial output.
- Report time zone is a fixed UTC offset from −12:00 to +14:00 in 15-minute steps.
  New quarter-hour observations refine calendar boundaries; older daily totals
  remain in the **UTC archive**, without approximate conversion to another offset.
  Chart and table grouping are independent; refresh uses the shared panel cadence
  and preserves the pinned export window.
- **Users → edit → Restrictions** adds weekly login windows and a temporary block.
  The server stores one JSON `access_schedule` value in `[user:name]`: `mode`,
  `utc_offset_minutes`, `windows`, optional `blocked_until` (inclusive start),
  `allowed_until` (exclusive end), the optional `pause_from`/`pause_until` pair
  for a one-time pause, and `disconnect_active`. Dates are UTC Unix seconds
  and are checked before weekly windows.
  TCP and UDP enforce server time. Existing sessions are not disconnected by the
  schedule by default; that is a separate flag. Login policy is independent of
  the statistics-report time zone.
- **End sessions** disconnects all devices for the user in the selected profile.
  The panel allows retries by default. The other mode makes compatible clients
  wait for a manual restart. For `POST /api/v1/clients/{username}/kick`, explicitly
  pass `reconnect_allowed: true` to allow retries; omitting it retains the previous
  no-retry behavior. Disable the account separately to block login.
- Administrator tokens can use five read-only endpoints:
  `GET /api/v1/statistics/users`, `GET /api/v1/statistics/users/export`,
  `GET /api/v1/statistics/profiles`, `GET /api/v1/statistics/profiles/export` and
  `GET /api/v1/statistics/sessions/{username}`. CSV is returned in the JSON field `csv`.
  Retain `until` and `utc_offset_minutes` for subsequent pages and exports.
  If the user report returns a `snapshot`, reuse it with the same filters,
  grouping and sort order for up to 15 minutes. On `snapshot_expired: true`,
  refresh and review the report before exporting again.
  The panel manual and RU/EN OpenAPI describe examples and bounds.
- New compact dashboard with CPU/RAM/disk summary, switchable VPN/WAN/resource
  charts, profile, incoming/outgoing and Direct Peer tables. Direct pairs
  initially select a profile with active pairs; manual selection survives
  refreshes. Service start time is separate from host uptime.
- Unified tables, tabs, badges, forms, dialogs and SVG remove/close buttons in
  both themes. Filters, sorting and pagination are kept per browser tab. A shared
  mechanism protects drafts and cancels obsolete reads.
- Configurable 5/10/15/30/60-second polling without duplicate header/dashboard
  requests. Writes have deadlines and are never automatically retried. Errors
  remain visible above dialogs; unknown data is not displayed as a current zero.
  Persisted accounting remains visible while the worker is unavailable.
- Settings diagnostics report VPN/storage readiness and actual full-restart
  authorization results with probe time and cache. Inconclusive is distinct
  from denied; no permissions are granted automatically.
- Improved bulk operations, individual bandwidth revisions, duplicate Kick
  protection and snapshot freshness. Backups have size preflight and observable
  download/restore results. Saved and confirmed active keys are distinguished;
  unconfirmed rotation blocks copying.
- Quick Start accepts a primary port from 1–65535 with conflict checks. Forms
  and diagnostics show applicable fields only; status reflects the running
  configuration without rewriting saved INI values.
- RU/EN OpenAPI clarifies panel partial responses, snapshot age, diagnostics,
  history, revisions, minimum scopes and conditional restart. API v1 formats remain unchanged.

### Statistics history and operation

- SQLite history recording is off by default. When enabled it stores host
  load, metric and accounted-traffic aggregates, and final completed-session
  counters with configurable retention. Disabling recording retains history.
  This is diagnostic telemetry, not billing or a replacement for quota accounting.
- Charts offer 5/15-minute and 1/6/24-hour windows, averages, peaks and gaps.
  Hover, touch and arrow keys inspect timestamped samples. User history supports
  up to 730 days and explicitly reports incomplete session recording and interruptions.
- The database defaults to 256 MiB (`QELI_STATISTICS_MAX_MIB`: 16–4096), with a
  64 MiB free-disk reserve, 32 MiB WAL guard and gradual page reclamation.
- **Settings → Backups** can include a consistent SQLite snapshot. Restoring it
  is a separate choice. Both options default to off. The panel inspects the archive
  before confirmation. Import **replaces** history rather than merging it and
  preserves recording settings and quotas. For large databases, use a
  [separate backup](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/eng/manuals/PANEL.md).
  Configuration history and rollback previews are on the Recovery tab.
- Users/group reload runs off worker threads with a 16 MiB users-file limit.
  DHCP journals are written outside the pool lock with rollback on failure;
  session/prefix indexes, candidate socket ownership and bounded IPC snapshots are improved.
- `QELI_USAGE_FILE` provides one absolute authoritative-accounting path for the
  supervisor, workers, CLI and backup. Move existing state only with the service
  stopped, preserving counters and quotas; see the [operations manual](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/eng/manuals/OPERATIONS.md).
- An implicit DNS listener follows the profile TUN address. NAT distinguishes
  automatic interface selection from explicit `if:eth0`. The installation
  template retains `firewall = managed`, `isolate_profiles = false` and a
  commented `inter_profile_allow` exception. Existing INI files are unchanged.

### Clients and dependencies

- Windows and macOS retain profile IDs and transport options during edits and
  avoid ambiguous service profile selection. Windows CLI validates configuration
  before contacting the service. OpenWrt validates the generated INI before
  changing the firewall or replacing the working configuration.
- Android and iOS fix active profile selection on backup restore and connection
  diagnostics. Android rejects empty `include`/`exclude` app lists. iOS retains
  app filter settings during edits and warns that the filter is not applied.

- Migrated Android JNI to the library's new API while preserving REALTLS
  interoperability and the Direct Peer signature scheme. The import test
  observes the real dialog in the Activity language, independently of the
  active SystemUI accessibility window.
- Windows GUI uses system Consolas in the log. Unhandled UI errors show at
  most one Qeli dialog; diagnostics and crash termination are preserved.
- Updated dependencies, the musl UDP build and original license resources.
  `rusqlite 0.44.0` / `libsqlite3-sys 0.41.0` include the SQLite fix for
  RUSTSEC-2026-0459 while retaining checked counter conversions. Native-core
  and APK recipes use the pinned VM302 tools.
  Updated Tokio 1.55.0, libc 0.2.192, socket2 0.6.7 and regex 1.13.2;
  the main and fuzz locks agree. Android updates Core/Core-ktx 1.20.0,
  Gradle 9.9.4, test-only org.json 20261213, Maven hashes and license resources.
  Fixed accounting host-test compilation without server statistics in client-only
  configurations; server history recording remains enabled when configured.

### Testing and Beta limitations

In the [Linux amd64 comparison](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/eng/reports/benchmarks/qeli_dev_linux_amd64_core_355321ba_2026-12-21.md),
delivered throughput at a mixed offered load of 2000 Mbit/s increased from
1545.1 to 1998.4 Mbit/s on upload and from 1379.8 to 1994.8 Mbit/s on download.
This measured commit `355321ba` on one testbed, not the final 0.8.8 binaries.
Later core changes prevent automatically attributing those figures to the release.

**Packaged Linux amd64 benchmark.** [0.8.8 results across 12 profiles](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/eng/reports/benchmarks/qeli_0.8.8_linux_amd64_throughput_1a2d1782_2026-12-27.md) ·
[Comparison with 0.8.7](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/eng/reports/benchmarks/qeli_0.8.8_vs_0.8.7_linux_amd64_2026-12-27.md).

On one testbed with Recordizer `required/opportunistic`, TCP throughput rose in
84 of 96 measurements and the UDP ceiling at ≤1% loss rose in 33 of 48 combinations.
Across the four UDP transports, median TCP gains were 84.6% for P1 and 79.9% for P4.
On `udp-faketls-awg` IPv4 download, the confirmed UDP load rose from 1000 to
2000 Mbit/s. TCP throughput fell in 7 of 8 `tcp-reality-tls` measurements.
These results cover individual profiles, not mixed traffic.

Direct Peer remains experimental and off by default. Builds and Linux checks do
not replace physical Windows, Apple, Android or router scenarios. This text does
not claim end-to-end Wintun/WinDivert qualification with kill switch. The Mesh
document is a plan, not a completed new feature. Actual final-kit results belong
in the separate certification matrix; this description is not PASS evidence.

[Full changelog](https://github.com/litvinovtd/qeli/blob/v0.8.8/CHANGELOG.md).
