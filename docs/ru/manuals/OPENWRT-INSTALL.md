# Установка клиента qeli на OpenWrt

Русский · [English](../../eng/manuals/OPENWRT-INSTALL.md)

Руководство для [опубликованной 0.8.6 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.6). Перед установкой проверьте пакет на своей прошивке.

> **0.8.3 / issue #205:** обновляйте бинарник **и** init-скрипт вместе. Служба
> передаёт физический путь `/var` с добавлением `/lib/qeli` как `STATE_DIRECTORY`;
> на стандартном OpenWrt это прежний `/tmp/lib/qeli`. Init не меняет права
> небезопасного каталога и не присваивает его себе. При ручном запуске нужно то же
> окружение: [хранилище состояния и восстановление](OPERATIONS.md#восстановление-физических-маршрутов-клиента).
> При включённых network namespaces управляемые маршруты требуют `SO_NETNS_COOKIE`,
> в том числе при `dns=off`. С 0.8.4 клиент допускает отдельный режим для ядра с
> доказанно отключённым `CONFIG_NET_NS`: маршруты привязаны к `boot_id`, `dns=off`,
> DNS/sysctl настраивает прошивка. Скрытые namespaces и ошибки доступа не разрешают
> fallback. [Условия совместимости](KEENETIC-DEPLOY.md#ядро-без-network-namespaces-084).

> **Объём аудита 0.8.2.** Физические роутеры исключены из согласованного аудита.
> SDK и изолированные проверки lifecycle не заменяют тесты вашей прошивки.
> Используйте артефакт точного опубликованного тега, проверьте архитектуру,
> поддержку TUN и имена firewall/интерфейсов. [Границы аудита](../reports/audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

Два способа установки: **A) готовый бинарник** с ручной установкой и зависимостями
opkg или **B) сборка из исходников** как feed-пакета `.ipk`. В обоих случаях
используются одинаковая конфигурация UCI/LuCI и служба procd.

## Выбор управления маршрутами

В совместимых сборках 0.8.6 есть секция **Router integration**.
Проверьте команды через `qeli-client router --help`. Direct Peer доступен
на поддерживаемых архитектурах. На MIPS используется пересылка через сервер.
[Требования Direct Peer](DIRECT-PEER.md#где-работает).

| Вариант | Настройка | Кто поддерживает маршруты/ограничения |
|---|---|---|
| Ручной, по умолчанию | `router_routing=external`, `router_firewall=external` | Ваши скрипты, mwan3/PBR, fw4 |
| Встроенный | Оба owner = `client` + JSON существующих сетей | Независимая служба `qeli-router` и ранний `qeli-guard` |
| Смешанный | Один компонент `external`, другой `client` | Владельцы разделены; VPN-only требует управляемого firewall при управляемых маршрутах |

Политика каждой сети: `direct` — WAN, `vpn_only` — TUN с запретом WAN,
`vpn_fallback` — VPN с разрешённым выходом через WAN при отказе. Это не то же
самое, что общий `gateway=1`: для встроенной маршрутизации нужны `gateway=0`,
`kill_switch=0`, `route_local=0`, `dns=off/system`; `pull_routes=false` выставляет
пакет. SSID/DHCP и допуск forwarding настраиваются отдельно.

**[Пошаговая настройка LuCI/UCI, JSON для двух WAN, подтверждение и возврат к скриптам](ROUTER-INTEGRATION.md#3-openwrt-настроить-через-luci).**
Там же описаны смешанные режимы, IPv6, DNS, хранение пароля и границы автоотката.
Изменение политик нужно подтвердить за 120 секунд после проверки нового входа.
Остановка процесса сохраняет guard; для возврата к ручной схеме используется
`/etc/init.d/qeli-router disable_policy`.

Дальнейший базовый пример с `gateway=1` относится к прежнему full-tunnel для всего
LAN. Для встроенных политик используйте настройки из связанной инструкции.

## 0. Требования на роутере

```sh
opkg update
opkg install kmod-tun ip-full iptables ip6tables ca-bundle
ls -l /dev/net/tun        # must exist (kmod-tun provides it)
```

- **Место:** проверьте размер бинарника своей архитектуры. Оставьте место для
  зависимостей, предыдущего бинарника и подготовки замены. При небольшой flash
  используйте **extroot** или USB/`/opt` overlay.
- **Режим по CPU:** маломощные **mipsel** (MT7621/7628) → `fake-tls` / `obfs` /
  `plain` (ChaCha20). `reality-tls` с двойным AEAD разумен только для **aarch64**.

## A. Готовый бинарник

1. Определите архитектуру (`opkg print-architecture` / `uname -m`), загрузите
   соответствующий `qeli-client-openwrt-<arch>` из **GitHub Releases**: aarch64,
   x86_64, mipsel или armv7, static musl. Скопируйте бинарник на роутер.

   > `qeli-openwrt/build/build_openwrt.py` — внутренний инструмент сопровождающего:
   > он собирает на частном стенде по SSH. Используйте релизный бинарник или SDK
   > из раздела B. Старый пример копировал `qeli-openwrt/dist/`, но это локальный
   > gitignored-каталог, отсутствующий в свежем checkout и способный содержать
   > старую сборку: при 0.7.14 там оставались бинарники 0.7.13. Берите файл из
   > загруженного релиза. У сопровождающего набор версии хранится в явном
   > `release/dist/v<version>/`. Исторический аудит: 2026-08-01, §7.

```sh
   # from your PC, from wherever you saved the download:
   scp qeli-client-openwrt-aarch64 root@192.168.1.1:/usr/bin/qeli-client
   # and the integration files, from a checkout of this repo:
   scp qeli-openwrt/files/qeli.init   root@192.168.1.1:/etc/init.d/qeli
   scp qeli-openwrt/files/qeli.config root@192.168.1.1:/etc/config/qeli
   scp qeli-openwrt/files/qeli.firewall.uci-defaults root@192.168.1.1:/etc/uci-defaults/99-qeli-firewall
   ```

2. На роутере задайте права и один раз примените defaults firewall zone:

```sh
   chmod 755 /usr/bin/qeli-client /etc/init.d/qeli /etc/uci-defaults/99-qeli-firewall
   chmod 600 /etc/config/qeli
   sh /etc/uci-defaults/99-qeli-firewall      # creates the `qeli` fw zone (or runs on next boot)
   ```

3. Перейдите к разделу **3. Настройка**.

## B. Из исходников: feed-пакет и .ipk

На сборочном хосте используйте **OpenWrt SDK той же версии и target, что прошивка**,
с закреплёнными feeds; границы проверки SDK приведены ниже.

```sh
# 1. Add the rust + luci feeds (rust is needed to compile the client).
./scripts/feeds update -a && ./scripts/feeds install -a

# 2. Drop the package into the tree (symlink or copy this dir).
mkdir -p package/qeli
cp /path/to/qeli-openwrt/Makefile /path/to/qeli-openwrt/verify-source.sh package/qeli/
cp -r /path/to/qeli-openwrt/files package/qeli/files
cp -r /path/to/qeli-openwrt/luci-app-qeli package/luci-app-qeli

# 3. Select and build.
make menuconfig        # Network → VPN → <*> qeli ;  LuCI → Applications → luci-app-qeli
make package/qeli/compile V=s -j1
make package/luci-app-qeli/compile V=s -j1

# 4. The .ipk lands in bin/packages/<arch>/…  — install on the router:
# Use the actual output names; SDK24.10.4 uses <ver>-r<release>.
opkg install ./qeli_<ver>-r1_<arch>.ipk ./luci-app-qeli_<ver>-r1_all.ipk
```

> **Где Cargo.toml?** Пакет сам загружает весь репозиторий через
> `PKG_SOURCE_PROTO:=git`, а Cargo-проект находится в `qeli/Cargo.toml`.
> Сборка переходит туда автоматически. В `package/qeli/` нужны только Makefile,
> сборочный `verify-source.sh` и `files/`; crate берётся из Git, не из локальной
> рабочей копии. Для изменённого crate укажите свой fork в
> `PKG_SOURCE_URL`/`PKG_SOURCE_VERSION` или локальное зеркало для `PKG_SOURCE_PROTO`.

`opkg install` устанавливает `kmod-tun`/`ip-full`/`iptables` и запускает firewall
uci-default автоматически.

## 3. Настройка

Получите параметры подключения из серверной ссылки, а ключ — на сервере:

```sh
# on the SERVER:
qeli add-client router1 --link --host vpn.example.com   # prints a qeli:// link
qeli show-identity                                       # prints the public key to pin
```

Несекретные параметры задаются через **UCI** или LuCI → Services → qeli VPN.
По умолчанию учётные данные хранятся в tmpfs на время загрузки и не попадают в
UCI. В новой интеграции доступно явное постоянное хранение `retain_secrets=1` в
root-only файлах; [как включить и удалить копию](ROUTER-INTEGRATION.md#7-пароль-и-обновление).

```sh
uci set qeli.main.server='vpn.example.com:443'
uci set qeli.main.user='router1'
printf '%s\n' '<password>' | /etc/init.d/qeli set_secret pass
uci set qeli.main.key='<64-hex server identity>'   # zero/empty = TOFU
uci set qeli.main.bind_static='1'                  # keep on with a real key (drop to 0 for TOFU)
uci set qeli.main.mode='fake-tls'
uci set qeli.main.sni='www.cloudflare.com'
uci set qeli.main.gateway='1'                      # 1 = route the WHOLE LAN through the tunnel
uci set qeli.main.dns='off'                        # leave the router's resolver alone
uci set qeli.main.enabled='1'
uci commit qeli
```

`gateway = 1` делает роутер **full-tunnel шлюзом**: зона firewall `qeli` выполняет
NAT LAN через туннель. `gateway = 0` — split tunnel: только подсеть туннеля и
маршруты, полученные от сервера.

### Прямая связь

В LuCI откройте **Службы → qeli VPN**. Если установленный клиент поддерживает прямую связь, здесь доступен переключатель **Allow direct peer connections**. При поддержке продления в простое и включённой прямой связи появляется **Keep direct connections while idle**. Сохраните настройки и переподключите клиент.

Для совместимых сборок настройте `qeli.main.peer_direct`, `qeli.main.peer_direct_transport` и при необходимости `qeli.main.peer_direct_cipher`. `qeli-client --print-peer-support` проверяет поддержку прямого обмена в целом. Для явного шифра `qeli-client --print-peer-cipher-support` должен вернуть `true`. Обновите бинарник вместе с пакетом. При несовместимой паре init сохраняет прежний INI и сообщает причину. Для продления в простое задайте `qeli.main.peer_direct_idle=1` на обоих клиентах с совместимым бинарником. Проверка поддержки — `qeli-client --print-peer-idle-support`. [Настройка прямой связи](DIRECT-PEER.md)

## 4. Запуск

```sh
/etc/init.d/qeli enable        # start on boot
/etc/init.d/qeli start
/etc/init.d/qeli status

logread -e qeli                # watch for "Auth OK"
ip addr show qeli0             # the tun should have an address
ip route                       # full-tunnel: 0.0.0.0/1 + 128.0.0.0/1 via qeli0
```

При full tunnel проверьте выход с клиента LAN: публичный IP должен стать адресом сервера.

```sh
# from a LAN PC:
curl -s https://api.ipify.org ; echo      # == server IP when gateway=1
```

## UDP-буферы: доработка в dev от 2 ноября 2026

Общий Linux-клиент автоматически пробует `SO_RCVBUFFORCE`, если ОС ограничила
обычный приёмный UDP-буфер. Это работает при `CAP_NET_ADMIN` и отсутствующем
`recv_buffer_size`; отдельные UCI/sysctl-настройки не нужны. Все архитектуры и
UDP-режимы используют одну реализацию. Учтены память, смена сети и отказ прав.
Ранее собранный кандидат 0.8.4 нужно обновить на сборку с этой правкой.

Проверка: `logread -e qeli` — строки `UDP socket buffers:` должны показывать
фактический размер и `receive_set_method`. При `receive_clamped=true` либо
`receive_budget_limited=true` изучите [лимиты и диагностику](UDP-BUFFERS.md).

## 5. Диагностика

| Симптом | Проверка |
|---|---|
| `/dev/net/tun missing` | `opkg install kmod-tun` |
| Зависание handshake на **LTE/4G WAN** | UDP-фрагментация 0.7.4 уже устраняет известную причину; проверьте соответствие `proto`/`mode` серверу |
| Ошибка `Auth` | Несовпадение `user`/`pass`/`key`; проверьте `qeli show-identity` на сервере |
| LAN видит туннель, но не интернет | `uci show firewall \| grep qeli`: нужны `name 'qeli'`, `masq '1'`, forwarding `lan → qeli`; `fw4 reload` |
| Циклические reconnect | Синхронизация времени `ntpd`, причина отключения в серверном логе |
| Нарушен DNS роутера | `dns='off'`: клиент не меняет `resolv.conf`, которым управляет dnsmasq |

Логи: `logread -e qeli`. Подробность:
`uci set qeli.main.log_level='debug'; /etc/init.d/qeli restart`.

`log_time_format` задаёт время в строках клиента: `none`, `datetime`, `rfc3339`,
`time`, `epoch`. По умолчанию `none`: procd передаёт stderr в syslog, который уже
добавляет время. Иное значение даст двойные метки в `logread`. `rfc3339` полезен
при отправке логов с роутера и сопоставлении UTC с сервером.

## Ошибки конфигурации и службы: разработка 0.8.2

Перед status controls сохраните поля через Save & Apply. Connect/Disconnect ждут
UCI commit/confirmation перед сменой службы; Restart использует ту же очередь
страницы. Apply может применить и другие staged UCI-пакеты. Ошибка службы
показывается, но не отменяет уже сохранённое намерение автозапуска.

Init публикует полный tmpfs INI с правами 0600 атомарным rename. Обычный отказ
render сохраняет прежний файл; MTU — 0 (auto) или 576..16602. Ошибка изменения,
commit или reload firewall останавливает startup и оставляет root-only tmpfs
pending marker для следующей попытки. Успешный no-op не перезагружает firewall.
Частичные UCI-изменения автоматически не откатываются. Исправьте причину и
перезапустите qeli. Shell/JavaScript fixtures не квалифицируют это на роутере:
историческая аппаратная проверка публичной 0.8.0 не распространяется на новые
исходники. [Q31](../reports/audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

Status polling читает видимый init UCI через ограниченный `service_status` RPC,
сохраняет несохранённые правки формы и показывает unknown при ошибке чтения.
Cross-build helpers отклоняют ошибки target, подготовки и передачи. Каждый
запуск загружает текущий checkout в новый частный каталог. Атомарная передача
со сверкой SHA256/ELF не квалифицирует полный ABI или runtime роутера.
Development-тесты выполняют закреплённые OpenWrt 24.10/25.12 ucode/fs на Linux;
native 24.10 rpcd/ubus/UCI/session ACL проверены в частном chroot. Проверки
non-PID1 procd и установки SDK-пакета в OpenWrt userspace описаны ниже.
Firmware runtime остаётся неквалифицированным, USER_EXCLUDED.

Первичные firewall defaults создают именованные секции, принадлежащие пакету;
существующая qeli zone сохраняется. Ошибка UCI create/commit или live reload
оставляет `/var/run/qeli/firewall-install-pending` и блокирует start. Исправьте
ошибку, успешно повторите `sh /etc/uci-defaults/99-qeli-firewall`, затем start.
Удаление marker не заменяет ремонт. Retry завершает секции без дублирования
devices/forwarding, но не откатывает частичные изменения. Marker находится в
tmpfs и не гарантирует восстановление после reboot.

Каждый helper создаёт частный каталог 0700
`/var/tmp/qeli-router-keenetic-XXXXXX` или `/var/tmp/qeli-router-openwrt-XXXXXX`,
загружает checkout и использует собственный target. `--sync` сохранён для
совместимости: загрузка выполняется и без него. Прежние `/opt/qeli-src` и общий
backup Cargo.toml не используются; ограничение manifest до rlib касается только
частной копии. Ошибка загрузки/закрытия оставляет `.router-sync-incomplete` и
останавливает запуск; повтор получает новый checkout. Каталоги сохраняются для
диагностики: после завершения удаляйте только проверенный напечатанный owned path.
Автоудаления нет. Cargo: `--locked`, `--jobs1`, без incremental cache. Установленные
toolchains и download cache Cargo могут оставаться общими между запусками.

Перед атомарной публикацией тот же SHA256-bound snapshot должен быть little-endian
ELF нужного class/machine с file-backed executable entry, без PT_INTERP/DT_NEEDED;
ARMv7 обязан объявлять EABI5 hard-float. Отказ сохраняет прежний локальный бинарник,
даже при совпадении с remote cache. Это не доказательство musl identity, CPU ISA,
полного MIPS float ABI, воспроизводимости или firmware runtime. Общая политика
router helpers: Rust 1.97.0, nightly-2026-06-10 для MIPS, Zig 0.13.0,
cargo-zigbuild 0.23.0. Неверные версии отклоняются; отсутствующие именованные
компоненты устанавливаются без смены default Rust. Ambient/encoded Rust flags
не меняют рецепт, MIPS soft-float задан явно, compiler overrides очищены,
wrappers отключены. Global Cargo config, PATH, общие installations и upload races
не дают hermetic/reproducible гарантии. SDK использует свой Rust feed/toolchain.
[Q31](../reports/audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

SDK-пакет требует Cargo.lock и проверяет client-only graph через
`cargo metadata --locked` до `cargo install --locked --jobs1`. Отсутствующий или
устаревший lock останавливает установку. Это не заменяет source SHA и
PKG_MIRROR_HASH при release cut и само по себе не проверяет настоящий SDK-пакет.

Удаление секретов сообщает filesystem failure и через CLI, и через LuCI;
отсутствующий файл — успешный no-op. Удаление не останавливает текущий VPN и не
стирает уже загруженные credentials: изменение применяет restart. При неудачном
commit legacy UCI migration сохраняет `/var/run/qeli/secret-migration-pending`
и повторяется на start даже при уже удалённых staged options. Исправьте ошибку
storage/UCI и повторите start. Гарантии reboot-транзакции или стирания старых
flash blocks нет; мигрированные credentials следует сменить.
Ошибка UCI load или несколько qeli firewall zones блокируют подготовку start.
Стандартные rc.common hooks возвращают ошибки подготовки/cleanup и передачи
ubus service submission. Ошибка stop cleanup/delete submission блокирует
следующий start в том же restart/reload. Недоступный procd/service socket —
ошибка команды; восстановите supervisor и повторите. Даже успешная submission
не подтверждает initialization, cleanup или связь VPN.

Повторный start сравнивает отрендеренный INI и volatile password через procd:
изменение заменяет процесс, совпадение сохраняет PID. Запись секрета сама по себе
не применяет его. Ошибка подготовки не удаляет работающий instance, render
failure сохраняет INI. Это не откатывает firewall/UCI и не подтверждает VPN.
`restart`/`reload` запрашивают явный restart.

Init renderer заключает строки в кавычки и экранирует двойные кавычки по общему
INI-парсеру. Кавычки, обратные слеши и значимые крайние пробелы в usernames и
volatile obfs keys сохраняются. В UCI/LuCI/stdin secret command вводите raw
значения без дополнительного INI escaping. ASCII controls для секретов запрещены,
из обычных UCI-значений удаляются. Экранирование не делает некорректный endpoint,
logging mode или другую настройку валидной: итог проверяет клиент.

Secret RPC использует фиксированные init-команды и передаёт credentials только
через stdin, как проверено с OpenWrt 24.10/25.12 ucode. Допустимы 1..4096 UTF-8
байт, без ASCII C0/DEL; считаются байты, не символы. В LuCI не добавляйте shell/INI
escaping. Configured требует читаемый regular file этого размера в физическом
runtime directory. Empty/oversize files, directories, FIFOs и symlinks не подходят.
Linked runtime directories и non-regular/linked destinations отклоняют запись.
Очистка также отклоняет linked runtime directory, чтобы не удалять чужие файлы;
отсутствующий каталог — no-op. Исправьте неожиданный filesystem object и повторите;
не считайте failed write применёнными credentials. Host-тесты покрывают реальные
ucode/fs и native 24.10 rpcd/ubus/UCI/session ACL в частном chroot. Другие тесты
проверяют официальный 24.10.4 x86 procd и rc.common с inert client: start/stop/reload,
respawn, autostart links и transport errors. Procd работает non-PID1; это не
проверка VPN cleanup/connectivity, SDK installation, HTTP serving, boot или
firmware. Замена путей администратором между проверкой и публикацией вне гарантии.

LuCI-пакет явно требует luci-base, rpcd-mod-ucode и ucode-mod-fs вместе с qeli:
без fs RPC object не зарегистрируется. Оба secret fields до RPC проверяют ASCII
controls, UTF-8 byte limit и Unicode. Ubus C-string transport не поддерживает NUL:
внешние RPC producers должны отклонить его до сериализации, иначе значение может
усечься до обработчика Qeli. Используйте валидный текст без control bytes.
LuCI session staging отделён от init-visible configuration до commit; глобальный
CLI UCI staging администратора — другой context, иногда видимый init до commit.
Перед service controls выполняйте Save & Apply.

### Проверка SDK-пакета

Используйте SDK версии/target вашей прошивки с pinned feeds. Аудит 7 октября
использовал официальный x86/64 SDK 24.10.4: реальные package metadata, IPv6 Kconfig,
LuCI IPK compilation/minification — PASS. Частный default-n fixture проверил
IPv4-only dependency branch; stock SDK фиксирует IPV6=y. Пакет сохраняет virtual
iptables providers и запрашивает ip6tables только при IPV6. LuCI использует
LUCI_MAINTAINER/LUCI_URL, как требует luci.mk.

Pinned Rust feed — 1.89.0; глобального rust-version в Cargo.toml нет. Срез F358
client-bin прошёл GNU check и musl compile/link с stock Rust 1.89.0, SDK GCC 13.3
и экспортированным SDK Build/Compile macro/profile. Свежий ELF прошёл CLI/INI
inspection в официальном rootfs 24.10.4. Использованы upstream prebuilt std;
это не квалификация SDK Rust bootstrap, source-download/release-cut pipeline,
других targets, VPN или firmware. Standalone helpers сохраняют Rust 1.97.0 и
свой объём проверки.

Recipe переводит только частный SDK Cargo.toml в rlib до metadata/install.
Допустимы каноническая декларация трёх типов и уже существующий rlib; неизвестная
декларация останавливает Cargo. Лишние cdylib/staticlib не собираются и не
устанавливаются; manifest/native ABI в репозитории не меняется. На release cut
проверяйте source tag/commit, PKG_SOURCE_DATE, source/mirror hashes. Имя Source
берите из реальных metadata: SDK 24.10.4 создаёт `.tar.zst`, не обязательно
`.tar.xz`. См. package/qeli/check FIXUP=1 в recipe. Recursive-dependency diagnostics
считайте отказом даже при make exit 0.

`scripts/test_openwrt_sdk.py` содержит три SDK и три реальные IPK-проверки.
SdkTests запускайте только в подготовленном owned SDK с `.qeli-audit-sdk`:
они временно меняют и восстанавливают .config/Config-build.in.
QELI_OPENWRT_LUCI_IPK выбирает IPK для IpkTests, включая 14 прежних LuCI fixtures
на minified JS. Пакет установленного роутера не читается. Offline opkg проверен
в официальном rootfs с настоящими signed dependencies: nft/legacy providers,
install/upgrade/remove, сохранение изменённого UCI и режимов 0600, ранние отказы.
Первичный empty-root FAIL сохранён; live postinst/fw4/procd не квалифицирован.
Используйте offline `/target` внутри owned chroot, а не offline-root `/`.
Шесть real-Cargo SDK macro tests в `scripts/test_openwrt_compile.py` требуют
явных owned compiler/template fixtures и не запускаются на роутере.
[Q31](../reports/audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

### Границы HTTP/session аудита

Реальный OpenWrt 24.10.4 uhttpd JSON-RPC bridge проверен на Linux namespace
loopback с native rpcd/ucode/UCI и SDK-built LuCI IPK. Шесть integration methods:
login, reader/writer permissions, unauthorized requests, secrets, закрытый набор
service verbs, session UCI apply/confirm, отказ session-ID impersonation,
revocation/idle expiry, static JS и malformed requests. Ограниченным rpcd users
нужен соответствующий read/write luci-base ACL дополнительно к luci-app-qeli:
framework даёт UCI RPC, Qeli — только scope qeli config/object. Обращение к сессии
обновляет idle expiry; Qeli ACL не менялся.

Требуются root в частных mount **и** network namespaces, loopback up,
QELI_OPENWRT_ROOTFS_TEMPLATE, QELI_OPENWRT_RPCD_TEMPLATE, QELI_OPENWRT_LUCI_IPK;
`scripts/test_openwrt_http.py` запускайте только в owned lab. Authentication bypass
нет. Service verbs используют inert adapter: live VPN, browser login/DOM, TLS и
общая cookie/CORS/CSRF policy LuCI не квалифицированы. Firmware исключён.
[Q31](../reports/audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

## Проверка сборки перед выпуском

Рецепт `scripts/router_toolchain.py` включает `native-record-aead` для
`aarch64-unknown-linux-musl`. Он повторно использует существующий Linux backend
сервера для обработки записей; формат пакетов и проверки аутентификации не
меняются. Для других архитектур рецепт сохраняет прежний переносимый backend.
Флаг не включается автоматически обычным `cargo build` или сборкой SDK.

Это оптимизация затрат CPU, а не гарантия отсутствия UDP-дропов. Под нагрузкой
проверяйте отдельно переполнение очереди UDP-сокета, внутренние очереди и
reassembly. Замер с приёмником на самом роутере расходует его CPU и не заменяет
тест с внешним LAN-клиентом. MTU TUN и внешний UDP-бюджет независимы; MTU TUN
на сервере также может ограничивать размер сегментов скачивания.

Сборки сопровождающего через Zig и router CI используют `scripts/router_zig.py`
с закреплённым native Zig. Адаптер удаляет только игнорируемый параметр линкера
`-Wl,-O1`, включая response-файлы rustc. Оптимизация Rust, fat LTO, диагностика
линкера и код завершения сохраняются. SDK использует свой toolchain.

Собирайте из чистой зафиксированной рабочей копии. Для проверки источника
сгенерируйте архив средствами OpenWrt SDK и передайте его через
`QELI_OPENWRT_SOURCE_ARCHIVE` в `python scripts/release_preflight.py <branch>`.
Проверьте, что `PKG_SOURCE_VERSION` указывает на полный SHA, исходники `qeli/`
совпадают с кандидатом, а SHA-256 архива соответствует `PKG_MIRROR_HASH`.
Оставьте исходники неизменными до конца проверки. Сборка пакета через SDK и
проверка на целевой прошивке выполняются отдельно.

Результаты сборок, проверок архива, preflight и обхода сбоя загрузки LLVM
сохранены в [отчёте за октябрь 2026](../reports/OPENWRT-SDK-2026-10.md).

## Внешний UDP-бюджет в UCI и LuCI

В LuCI доступны отдельные поля **Outer UDP payload limit** и
**Automatic UDP path probing**. Обвязка передаёт их из UCI в рабочий INI:

```sh
# Автоматический режим: измерение обоих направлений и локальная обработка EMSGSIZE.
uci set qeli.main.udp_payload_size='0'
uci set qeli.main.mtu_probe='1'
uci commit qeli
/etc/init.d/qeli restart
```

Для заранее измеренного стабильного потолка можно задать, например,
`uci set qeli.main.udp_payload_size='1452'`, затем сохранить UCI и перезапустить
клиент. Ненулевой размер `548..65507` выключает активные пробы независимо от
`mtu_probe`; это полный UDP payload вместе с QUIC/obfs, без IP/UDP-заголовков.
`mtu` продолжает управлять только внутренним TUN. Сочетание
`udp_payload_size=0` и `mtu_probe=0` использует консервативные 548/1232 байта,
а не произвольный предел 1452. Подробности и поведение DATA_FRAG описаны в [CONFIG](CONFIG.md).

Обновлять нужно клиент **и init-обвязку**: старый init может не передавать эти
UCI-поля. Неверные размеры, переполнение числа и некорректное значение `mtu_probe`
отклоняются без замены действующего runtime-конфига. Внешние hotplug/mwan3-скрипты
и встроенное управление маршрутизацией остаются отдельным выбором; настройка
UDP-бюджета не передаёт клиенту владение сетями или firewall.

При удалённой установке сначала сохраните предыдущий бинарник, init и конфиг,
проверьте независимый административный вход и запустите локальный таймер отката.
Подтверждайте обновление после свежего SSH-входа, передачи данных и проверки
искусственного снижения PMTU. На существующей сети с собственными monitor/hotplug
обновляйте обвязку с сохранением их контрактов, включая формат PID-файла.
