# Qeli 0.8.6 Beta — в разработке / in development

## Русский

Разработка 0.8.6 началась. Версия ещё не выпущена, а состав изменений будет
уточняться по мере разработки. Для установки используйте
[опубликованную 0.8.5 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.5).

В разрабатываемой 0.8.6 экспериментальная прямая связь доступна в штатных
сборках Linux amd64/arm64 и Android. Для macOS пересобрана universal-библиотека. Сетевой режим macOS с включённым kill switch пересылает трафик через сервер. В режиме `auto` Qeli использует
проверенный UDP, затем TCP, затем пересылку через сервер. В INI также доступны
`prefer_tcp`, `udp_only` и `tcp_only`. В панели можно проверять путь в каждом
направлении, приостанавливать отдельные пары и запрещать прямой обмен для учётной записи. Настройка выключена
по умолчанию. Linux-шлюзы могут напрямую связывать частные IPv4-сети нескольких офисов. Qeli восстанавливает зависший основной TCP после проверки нового сокета. Android показывает текущий путь в журнале и сохраняет его счётчики в отчёте. Руководство по Direct Peer находится в `docs/ru/manuals/DIRECT-PEER.md`.

В панели или INI для прямых TCP/UDP можно выбрать AES-128-GCM, AES-256-GCM или ChaCha20-Poly1305. Пары с несовместимым выбором продолжают обмен через сервер. Проверка доставки различает размеры пакетов, а для совместимых клиентов пробы в простое идут реже.

Шлюзы используют `PEER_LAN_V2` для расширенных списков подсетей. Короткие списки совместимы со старыми шлюзами через `PEER_LAN_V1`. Если пара не может согласовать полный список, трафик идёт через сервер. На Linux-стенде с 33 офисами и 24 подсетями на шлюз все 528 пар вышли на прямой UDP с включённым kill switch. Все открытые TCP-соединения пережили переключение путей. Результаты сохранены в `release/lab-results/direct-peer-0.8.6.json`.

Прямой трафик шифруется, проходит без маскировки основного туннеля и не учитывается в статистике сервера. Для прямого пути нужна поддержка на сервере и обоих клиентах. Отключение прямой связи через reload освобождает дополнительный UDP-сокет TCP-профиля.

## English

Development of 0.8.6 has started. This version has not been released; the notes
will be updated as changes land. For installation, use the
[published 0.8.5 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.5).

The 0.8.6 development builds for Linux amd64/arm64 and Android include
experimental direct connections. The native macOS universal library includes direct peers. With the macOS kill switch enabled, these connections use server forwarding. In `auto`, Qeli uses verified UDP, then TCP,
then server forwarding. The INI also supports `prefer_tcp`, `udp_only` and
`tcp_only`. The panel shows directional paths, supports pair pauses and allows
administrators to disable direct forwarding for an account. It is disabled by default. Linux gateways can route directly between the private IPv4 LANs of multiple offices. Qeli verifies a new socket before replacing a stalled main TCP connection. Android shows direct path changes in the log and includes counters in the diagnostic report.
The panel and INI can select AES-128-GCM, AES-256-GCM, or ChaCha20-Poly1305 for direct TCP/UDP. Peers with incompatible cipher policies use server forwarding. Short probes track path availability. Larger packet failures are handled independently, including within a size band. Untouched packets can return through the server after revocation while the main VPN session is active. The server retries revocation to the remaining peer after a session ends. Compatible idle peers probe less frequently.

Gateways use `PEER_LAN_V2` for larger subnet lists. Short lists remain compatible with older gateways through `PEER_LAN_V1`. If a pair cannot negotiate its full list, it uses server forwarding. A Linux lab run with 33 offices and 24 subnets per gateway verified direct UDP for all 528 pairs with the kill switch enabled. All open TCP connections survived path switching. Results are in `release/lab-results/direct-peer-0.8.6.json`.

Direct traffic is encrypted, uses its own format without primary tunnel masking, and is excluded from the server traffic totals. Both clients and the server need compatible support. Disabling direct peers via reload releases the extra UDP socket on a TCP profile.

The Direct Peer guide is in `docs/eng/manuals/DIRECT-PEER.md`.
