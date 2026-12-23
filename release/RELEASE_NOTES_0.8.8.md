# Qeli 0.8.8 Beta

[Русский](#русский) · [English](#english)

## Русский

0.8.8 обновляет UDP, PMTU, восстановление соединений и рабочие сценарии панели.
Появилась необязательная локальная история статистики; учёт трафика и квоты
остаются независимыми от неё.

### Транспорт и восстановление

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
  Минимальные клиенты и другие платформы сохраняют свои поддерживаемые backend.
- PMTU определяется отдельно для каждого направления. Сохраняются сведения
  ядра из первой отправки, периодических проб и асинхронных ошибок приёма.
  Подтверждённый ядром потолок действует на том же физическом пути до его
  смены. Временное снижение без достоверного MTU снимается только успешными
  пробами. Ручной размер — верхняя граница, не обход PMTU.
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
  Базу резервируют отдельно согласованным снимком SQLite, не обычным архивом
  конфигурации. Подробнее: [руководство панели](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/ru/manuals/PANEL.md).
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

- Android JNI переведён на новый интерфейс библиотеки; совместимость REALTLS
  и схема подписей Direct Peer сохранены. Тест импорта проверяет настоящий
  диалог на языке Activity, независимо от активного окна SystemUI.
- Windows GUI использует системный Consolas в журнале. Необработанная ошибка
  UI показывает не более одного окна Qeli; аварийное завершение и диагностика сохранены.
- Обновлены зависимости, musl-сборка UDP и оригинальные лицензии.
  `rusqlite 0.41` / `libsqlite3-sys 0.39` включают исправленную SQLite для
  RUSTSEC-2026-0459; проверяемые преобразования счётчиков сохранены.
  Рецепты нативных ядер и APK используют закреплённые инструменты VM302.
  Исправлена компиляция host-тестов учёта без серверной статистики в client-only
  конфигурациях; серверная запись истории не отключена.

### Проверки и ограничения Beta

В [сравнении на Linux amd64](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/ru/reports/benchmarks/qeli_dev_linux_amd64_core_355321ba_2026-12-21.md)
при смешанной нагрузке 2000 Мбит/с доставленная скорость выросла с 1545,1 до
1998,4 Мбит/с на отдаче и с 1379,8 до 1994,8 Мбит/с на скачивании. Замер
относится к коммиту `355321ba` на одном стенде, а не к итоговым файлам 0.8.8.
Последующие изменения ядра не позволяют автоматически перенести эти цифры.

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
  packet format. Minimal clients and other platforms keep supported backends.
- PMTU is determined separately in each direction. Kernel evidence from initial
  sends, periodic probes and asynchronous receive errors is retained. A confirmed
  ceiling remains on the same physical path until it changes. Only successful
  probes lift temporary reductions without credible MTU evidence. A manual size
  is an upper bound, not a way to bypass PMTU.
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
  64 MiB free-disk reserve, 32 MiB WAL guard and gradual page reclamation. Back up
  SQLite separately using a consistent snapshot, not an ordinary configuration
  archive. See the [panel manual](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/eng/manuals/PANEL.md).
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

- Migrated Android JNI to the library's new API while preserving REALTLS
  interoperability and the Direct Peer signature scheme. The import test
  observes the real dialog in the Activity language, independently of the
  active SystemUI accessibility window.
- Windows GUI uses system Consolas in the log. Unhandled UI errors show at
  most one Qeli dialog; diagnostics and crash termination are preserved.
- Updated dependencies, the musl UDP build and original license resources.
  `rusqlite 0.41` / `libsqlite3-sys 0.39` include the SQLite fix for
  RUSTSEC-2026-0459 while retaining checked counter conversions. Native-core
  and APK recipes use the pinned VM302 tools.
  Fixed accounting host-test compilation without server statistics in client-only
  configurations; server history recording remains enabled when configured.

### Testing and Beta limitations

In the [Linux amd64 comparison](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/eng/reports/benchmarks/qeli_dev_linux_amd64_core_355321ba_2026-12-21.md),
delivered throughput at a mixed offered load of 2000 Mbit/s increased from
1545.1 to 1998.4 Mbit/s on upload and from 1379.8 to 1994.8 Mbit/s on download.
This measured commit `355321ba` on one testbed, not the final 0.8.8 binaries.
Later core changes prevent automatically attributing those figures to the release.

Direct Peer remains experimental and off by default. Builds and Linux checks do
not replace physical Windows, Apple, Android or router scenarios. This text does
not claim end-to-end Wintun/WinDivert qualification with kill switch. The Mesh
document is a plan, not a completed new feature. Actual final-kit results belong
in the separate certification matrix; this description is not PASS evidence.

[Full changelog](https://github.com/litvinovtd/qeli/blob/v0.8.8/CHANGELOG.md).
