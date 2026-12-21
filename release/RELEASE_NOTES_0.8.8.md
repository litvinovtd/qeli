# Qeli 0.8.8 Beta

[Русский](#русский) · [English](#english)

## Русский

В 0.8.8 основное внимание — обработке UDP в Linux, восстановлению соединений
при смене сети и точности диагностики в веб-панели.

- **UDP в Linux.** Сервер принимает пакеты ограниченными пачками и
  распределяет их между писателями TUN. Буферы используются повторно.
  Пакетная отправка с UDP GSO работает на сервере и подключённых клиентских
  сокетах; при недоступности GSO остаётся обычная отправка.
- **PMTU и roaming.** Поиск максимального размера пакета ведётся отдельно
  для каждого направления. Упрощены смена сетевого пути и восстановление
  UDP-соединения.
- **Веб-панель.** Форма профиля, статус транспорта и диагностика показывают
  только применимые поля. Статус учитывает настройки запущенного профиля до
  перезапуска, а снимок отключённого клиента сохраняет его собственный транспорт.
  Сохранённый INI не меняется.
- **Клиенты и зависимости.** Android JNI обновлён, совместимость REALTLS и
  схема подписей Direct Peer сохранены. Windows использует системный Consolas
  в журнале и открывает не более одного окна Qeli при необработанной ошибке UI.
  Лицензии синхронизированы с зависимостями; исправлена сборка на musl.

В [сравнении на Linux amd64](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/ru/reports/benchmarks/qeli_dev_linux_amd64_core_355321ba_2026-12-21.md)
при смешанной нагрузке 2000 Мбит/с доставленная скорость выросла с 1545,1 до
1998,4 Мбит/с на отдаче и с 1379,8 до 1994,8 Мбит/с на скачивании. Замер
относится к коммиту `355321ba` на одном стенде, а не к итоговым файлам 0.8.8.

[Полный список изменений](https://github.com/litvinovtd/qeli/blob/v0.8.8/CHANGELOG.md).

## English

0.8.8 focuses on Linux UDP processing, connection recovery after a network
change, and more accurate diagnostics in the web panel.

- **Linux UDP.** The server receives bounded batches, distributes them across
  TUN writers and reuses buffers. UDP GSO batching is used on the server and
  connected client sockets; regular sends remain a fallback when GSO is unavailable.
- **PMTU and roaming.** Maximum packet size is probed separately for each direction.
  Network handovers and UDP recovery have been simplified.
- **Web panel.** Profile forms, transport status and diagnostics show only
  applicable fields. Status uses the running profile until restart; a remembered
  client snapshot preserves its own transport after disconnect. Saved INI values
  are unchanged.
- **Clients and dependencies.** Android JNI was updated while preserving REALTLS
  interoperability and the Direct Peer signature scheme. On Windows, the log
  uses system Consolas and unhandled UI errors show at most one Qeli dialog.
  Licenses were synchronized with dependencies, and the musl build was fixed.

In the [Linux amd64 comparison](https://github.com/litvinovtd/qeli/blob/v0.8.8/docs/eng/reports/benchmarks/qeli_dev_linux_amd64_core_355321ba_2026-12-21.md),
delivered throughput at a mixed offered load of 2000 Mbit/s increased from
1545.1 to 1998.4 Mbit/s on upload and from 1379.8 to 1994.8 Mbit/s on download.
This measured commit `355321ba` on one testbed, not the final 0.8.8 binaries.

[Full changelog](https://github.com/litvinovtd/qeli/blob/v0.8.8/CHANGELOG.md).
