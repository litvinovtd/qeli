# OpenWrt SDK и standalone-сборки — октябрь 2026

[English](../../eng/reports/OPENWRT-SDK-2026-10.md) · [Руководство по установке](../manuals/OPENWRT-INSTALL.md)

Ниже — журнал проверок OpenWrt SDK 24.10.4 и standalone-клиента во время аудита 0.8.2. Результаты относятся к указанным исходникам, инструментам и стендам.

## Размеры проверенных ELF 0.8.2

- **Место:** ELF клиента 0.8.2 занимает 8.93 МиБ (aarch64), 9.07 МиБ (armv7),
  9.66 МиБ (x86_64) или 10.87 МиБ (mipsel). Дополнительно нужны зависимости,
  предыдущий бинарник и место для подготовки замены. Размер ELF не равен полному
  бюджету установки. При небольшой flash используйте **extroot** или USB/`/opt` overlay.

## Компилятор и промежуточная сборка: разработка 0.8.2

Общий helper получает rustc выбранного pin через `rustup which --toolchain ... rustc`,
проверяет executable и явно передаёт Cargo. CARGO_TARGET_DIR и CARGO_BUILD_BUILD_DIR
указывают в target owned run: обычные build.rustc/build.build-dir и ambient build-dir
не должны перенаправить эти входы. Router CI следует той же политике.
Linux gate `keenetic_verify.py` использует Rust 1.97.0 с его Clippy, не default host;
отсутствие compiler resolution останавливает Cargo. Wrapper/encoded flags — по
общей политике.

Это ограниченная изоляция окружения, не полностью hermetic build. Cargo home/ancestor
configuration, forced environment, profile/source/linker overrides, PATH/shared
registry/tool caches и clean independent Qeli A/B требуют своей квалификации.
Семь real-Cargo methods используют Linux fixtures без dependencies; они не
квалифицируют новый Qeli cross build, Zig, SDK Rust или router ABI/runtime.
[Q31](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

Следующее изменение runtime generation F361 имеет свежие GNU Rust 1.97 unit/check,
production Clippy/fmt. Предыдущая SDK 1.89/musl квалификация относится к F358,
а не этому последующему изменению. [Q31](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

## Release profile standalone helper: разработка 0.8.2

`scripts/router_toolchain.py` явно передаёт дочернему Cargo пять полей release:
lto=fat, codegen-units=1, opt-level=3, strip=true, panic=abort. Standalone helpers
OpenWrt/Keenetic и Linux host gate переопределяют ambient значения этих полей,
включая FFI panic=unwind, Cargo home и ancestor config. Router CI получает тот же
набор через `python3 scripts/router_toolchain.py --print-release-profile` из корня.
FFI сохраняет отдельную unwind policy, SDK feed profiles не меняются.

Проверены реальные GNU mini-crates и pinned Zig x86_64-musl mini-probe, не новый
полный Qeli/cross/firmware build. Остальные profile keys, forced child env,
source/linker/PATH/caches и clean Qeli A/B пока изолированы не полностью.

Helper также remap-ит частный source root в `/usr/src/qeli` для `file!()`/panic
diagnostics; реальные пути config не меняются. F365 проверил две независимые
полные x86_64-musl сборки Qeli с fresh target/Zig caches и одинаковыми offline
registry copies: byte-identical ELF, help/version и INI metadata — PASS. Это
заменяет прежнее A/B NOT_RUN только для этого target/recipe; остальные targets,
SDK/CI path policy и произвольные окружения остаются отдельными проверками.
См. Q31.

### Обновление: standalone A/B и preflight, 7 октября 2026

Q31-V006 завершает independent full A/B aarch64, armv7 и mipsel: каждая пара
byte-identical. С sealed input-matched парой F365 x86_64 все четыре standalone
targets имеют ограниченное A/B evidence. Шесть новых ELF также прошли static
admission и QEMU help/version/INI. Это заменяет прежнее NOT_RUN других targets,
но не квалифицирует firmware, router networking или полный SDK release pipeline.

`python scripts/release_preflight.py <branch>` запускает optional 32-bit lab gate 2
при заданном QELI_LAB_PASS. До SSH отклоняются dirty source/recipe inputs; exact
bytes замораживаются из одного committed `qeli/` Git archive и собираются в частном
checkout общим pinned/locked one-job recipe. Проверяются fetched SHA256 и static
ELF, SSH закрывается при успехе/ошибке. QELI_LAB_SRC устарел. Публикации нет,
checkout сохраняется для анализа. Helper может установить отсутствующие named
tools. Полный live preflight/CI dispatch, SDK bootstrap/source-pin/mirror release-cut
остаются отдельными проверками.

## Допуск OpenWrt release source: разработка 0.8.2

Gate 3 `scripts/release_preflight.py` требует committed участвующие inputs,
одну literal `:=` декларацию на source/version/hash variable, полный immutable
commit SHA и тот же committed `qeli/` tree, что candidate. Branch/tag, короткий ID,
повторные/qualified/eval/define/undefine metadata, отсутствующий/неверный Cargo
`[package].version`, dirty inputs и Git errors дают отказ. Git запускается из
корня с timeout 30 секунд. Более старый commit с тем же crate tree допустим:
запись pin сама создаёт ещё один commit, точное равенство HEAD не требуется.

Перед preflight задайте QELI_OPENWRT_SOURCE_ARCHIVE — локальный **SDK-generated
Source archive**. Имя берите из package metadata, создавайте/проверяйте через
SDK download/check recipe и коммитьте соответствующие pin/hash. Gate 3 сверяет
SHA256 с PKG_MIRROR_HASH; отсутствующий, пустой, nonregular, linked, несовпадающий
или наблюдаемо меняющийся файл отклоняется. Download, extraction и публикации
нет. Синтаксически правильного hash уже недостаточно. Проверяется mirror integrity,
но не реконструируется SDK generation/Rust bootstrap, произвольный Make/environment
или privileged replacement после последнего наблюдения. Development pin/hash
не меняются; release-cut квалифицируется отдельно. Нужен Python 3.11+ для TOML.

25 real temporary-Git/local-file methods прошли Linux uid/gid 65534, включая
четыре прежних fail-open и FIFO/link refusal. Обычный CI выполняет 24 и явно
пропускает только opt-in historical-baseline; lab с baseline выполняет все 25.
Также прошли 18 CI и 15 router release methods. Checksum fixtures не являются
новыми SDK-generated release archives; запуск релиза или Actions не заявляется.

## Проверка SDK archive до prepare/compile: разработка 0.8.2

Настоящий SDK 24.10.4 Git fallback способен вернуть 0 и распаковать source при
неверном PKG_MIRROR_HASH; обычный download даже не обязан вывести CHECK warning.
Поэтому build-only `verify-source.sh` вызывается в Hooks/Prepare/Pre и при входе
в Build/Compile до Cargo/projection. Копируйте его рядом с Makefile, как выше;
на роутер он не устанавливается. Missing/empty/nonregular/linked archive,
malformed/nonmatching hash и hash-tool failure блокируют build. Явные SDK developer
overlays допустимы, но не mirror-qualified. Privileged mutation после проверки
и произвольные Make overrides вне защиты.

Для релиза закрепите immutable source, выполните download, SDK check FIXUP=1,
независимо проверьте Source archive/hash и задайте QELI_OPENWRT_SOURCE_ARCHIVE.
Аудит использовал `make -C package/qeli TOPDIR=/absolute/sdk download CHECK=1
FIXUP=1 -j1`: SDK check/fixup без host build. Development pin/hash меняются
только при настоящем release cut.

SDK дважды создал одинаковый archive из private fixture commit с точно тем же
qeli tree, что candidate. Prepare отвергает bad hash до unpack, valid prepare
сохраняет tree. GNU make экспортирует реальный Compile macro, inert Cargo seam
подтверждает 0 вызовов при bad hash и 2 при valid. SDK archive проходит source
gate. Девять shell methods прошли dash/ash без root, 25 source methods — PASS.
Это закрывает scoped archive/prepare admission, не полный bootstrap, новую
компиляцию/установку клиента, Actions или firmware.

## Maintainer 32-bit preflight helper: разработка 0.8.2

Live Gate2 собрал ARMv7/MIPS release из текущего committed qeli tree по pinned
Zig/Rust recipe со скачанным SHA256 и static ELF. 32 реальных QEMU CLI/INI
inspection прошли без root на cortex-a7/24Kc. Это дополняет SDK 1.89 scope;
данные две сборки — maintainer Zig, не SDK Rust bootstrap.
Весь preflight/Actions и production release-cut pin/hash остаются отдельными.
QEMU inspection не квалифицирует router VPN/TUN/firewall/firmware. Raw evidence
сохранён, временные build/emulation roots удалены; опубликованные артефакты и
production pin/hash не менялись.

## Стабильный source во время preflight

Запускайте `python scripts/release_preflight.py <release-branch>` из чистой
committed working tree, включая non-ignored untracked inputs. Preflight печатает
admitted commit и сверяет между gates и после certification. Не коммитьте, не
редактируйте и не переключайте ветку во время работы: drift даёт FAIL и
останавливает следующие gates. Optional lab snapshot/report должен содержать
тот же commit. Обычные gate failures накапливаются; certification timeout 120
секунд также даёт отказ. Ignored caches и изменение, целиком отменённое внутри
gate, вне boundary guard. Preflight не блокирует Git и не разрешает публикацию
после дальнейших правок. Optional lab gate не заменяет SDK build, source pin/archive
generation и успешный CI точного commit.

## Реальная интеграция SDK client package, 8 октября 2026

Для x86/64 OpenWrt 24.10.4 получено scoped source-to-IPK evidence: private Git
fixture с exact current qeli tree, SDK-generated/admitted archive, prepare,
real client-only Cargo build, GCC 13.3 musl link, package install/dependency
check/strip и IPK generation. Nested make выявил broken sed anchor; Compile
проверяет точную accepted crate declaration до projection и использует команду,
переживающую SDK expansion. Шесть real-Cargo boundary cases — PASS.

Свежий IPK прошёл семь offline opkg install/upgrade/remove/corruption cases
с настоящими rootfs/dependency packages и девять client executions в isolated
OpenWrt userspace. Прошли nft и legacy providers; forced dependencies и фиктивных
installed records не было. r2 — upgrade fixture. Firmware и VPN не проверялись.
Использованы private official prebuilt Rust/std 1.89.0 и copied registry через
direct SDK entry. Rust bootstrap, cold/hermetic compilation, другие targets,
production pin/hash cut и текущий успешный Actions/preflight не квалифицированы.
Production pin/hash не менялись. Для release build нужен полный SDK dependency
graph; audit bootstrap shortcut не является release certification.
[Q31](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

### Standalone 32-bit проверка, 8 октября 2026

После publication-lock change committed source пересобран Gate2 для ARMv7/MIPS.
Оба ELF/SHA и 32 QEMU CLI/INI cases прошли cortex-a7/24Kc uid 65534. Ещё 14 executions
проверяют exact production publication-lock/budget modules с той же standalone
release policy. В этом объёме регрессии нет. Это не full cfg(test), firmware/VPN,
SDK bootstrap или новое clean A/B. Прежний four-target A/B сохраняет исходные
дату/source. [Артефакты и границы Q31](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

## Ошибка загрузки Rust feed LLVM: SDK 24.10.4, 14 октября 2026

Pinned packages feed f1470815f41f использует Rust 1.89.0 и
`--set=llvm.download-ci-llvm=true`. Изолированный Host/Compile собрал bootstrap,
затем получил HTTP 404 для pinned CI rust-dev artifact. Компиляция Qeli не
началась. Повтор download или правки INI/DNS/firewall Qeli зависимость не исправят.

Для полного source toolchain build в private SDK/feed замените только
`--set=llvm.download-ci-llvm=true` на `--set=llvm.download-ci-llvm=false` в
`feeds/packages/lang/rust/Makefile`, сохранив host/target flags и source version/hash.
Очистите собственное build state Rust host package и повторите configure:
одного generated bootstrap.toml недостаточно, Host/Configure может его перезаписать.
Это выбирает bundled LLVM source вместо недоступного CI binary, требует ресурсов
и отдельных Host/Compile/Host/Install и Qeli SDK проверок. Поздний qualified
Clang-host результат описан ниже; pin/hash и явную конфигурацию сохраняйте.
Прежний qualified SDK/IPK использовал official prebuilt Rust/std 1.89: это package
integration, не cold bootstrap. [Отказ и cleanup](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

### Ранняя ограниченная source-LLVM попытка, 14 октября 2026

Единственная private-feed правка `download-ci-llvm=false` прошла prepare/configure,
bootstrap compilation и вошла в C++ LLVM. Последний Ninja indicator — 548/3710;
owned time guard остановил попытку. LLVM/rustc/dist/Host/Install и cold SDK/IPK
тогда оставались неквалифицированными. Исходный CI 404 сохранён отдельно.
Это подтверждает configured bypass, не полный toolchain. Production feed не
менялся. [Результат и очистка](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

### Последующая Clang-попытка: лимит места, 14 октября 2026

Private Clang 19 GNU host дошёл до LLVM 3340/3710 и остановился при 1003.2 МиБ
свободного места, ниже порога 1024 МиБ. Rust stage2/dist и Host/Install не
завершились; cold SDK/opkg не запускался. Pinned Rust source/feed и musl target
compiler/linker сохранены, host cc/cxx и jobs=1 заданы явно. На этом этапе
source fallback ещё не квалифицирован.
Owned root/unit удалены после проверки архива; локально оставлен evidence archive
142834 байта. Перед retry нужен значительно больший запас диска.
[Rust compiler guide рекомендует 30GB+](https://rustc-dev-guide.rust-lang.org/building/prerequisites.html):
это общая рекомендация, не измеренный минимум данного pinned dist build.
[Clang disk failure](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

### Точная GNU-host Clang конфигурация квалифицированного варианта

Ниже конфигурация x86_64 GNU build host и x86_64 musl target проверенного source
bootstrap. Другие hosts, firmware и architectures требуют отдельных проверок.
Используйте private SDK/feed с pinned Rust source version/hash; установите
существующий аргумент llvm.download-ci-llvm=false, выполните Host/Prepare и
Host/Configure. В resolved `rustc-1.89.0-src` редактируйте существующий generated
config.toml или bootstrap.toml, не создавайте второй config. Проверенные host
executables: `/usr/bin/clang`, `/usr/bin/clang++`, оба Clang 19.
Добавьте/измените только поля **в существующих секциях**, не заменяйте весь config:

```toml
[build]
jobs = 1

[target.x86_64-unknown-linux-gnu]
cc = "/usr/bin/clang"
cxx = "/usr/bin/clang++"
```

Остальные поля, GNU build/host triples, target list и весь
`[target.x86_64-unknown-linux-musl]` сохраняются. Musl target использует SDK
`x86_64-openwrt-linux-musl-gcc`/`g++` и gcc linker: host Clang не заменяет target
tools. Host/Configure способен пересоздать config; после него сверяйте effective
configuration повторно. До Qeli package проверьте LLVM CMake compiler IDs/paths,
Host/Compile и Host/Install, установленный Rust/Cargo 1.89 и musl std. Intermediate
compiler или сообщение Dist не подтверждают полный результат.

Кампания 15 октября завершила LLVM/Rust Host/Compile и Host/Install: это
квалификация compiler configuration, ещё не Qeli SDK package. Следующий consumer
отказал на defconfig: external PATH начинался с staging_dir/host/bin и prerequisite
checks находили собственные canonical symlinks. Входите в top-level SDK с external
tools в PATH, например private `deps/usr/bin:/usr/bin:/bin`, очистите inherited
ORIG_PATH и дайте OpenWrt добавить generated tools самостоятельно. Не обходите
это через FORCE=1. Старая consumer cleanup удалила установленный compiler: логи
сохранены, бинарники повторно использовать нельзя. См. датированный Q31.

### Квалифицированный Clang-host source bootstrap, 2026-10-15

Поздняя private SDK кампания завершила LLVM source, Rust 1.89 stage2/dist,
Host/Install, обычный package/qeli/compile graph, семь opkg и девять userspace/CLI/INI
cases. Pin Rust source/feed и musl compiler/linker сохранены. Кроме
download-ci-llvm=false выбраны installed Clang 19 для GNU host cc/cxx и jobs=1
после Host/Configure в существующих build/host sections; повторный Configure
может их пересоздать. Результат одного controlled host не обещает общие
минимальные ресурсы.

Direct host-* goals и root graph используют разные Rust install stamps — host
и hostpkg. R8 создал IPK, но вскрыл замаскированный upstream Host/Install failure
после dist autoremove и post-check refusal. Продолжение сверило весь installed
prefix с qualified source-built backup, явно перенесло только cache metadata
в root graph namespace, затем квалифицировало normal graph reuse и тот же IPK.
Исторический R9 refusal на .built_check timestamp сохраняется; R10 принимает
нормальную metadata mutation со сверкой contents/tool identity. Это explicit cache
handoff, не чистый first-bootstrap-to-root-graph. Failures сохранены. В будущих
bootstrap/consumer используйте согласованный SDK graph namespace; одного make
exit недостаточно для вывода об установке.

Chroot проверки требуют PATH=/usr/sbin:/usr/bin:/sbin:/bin. Lab systemd manager
имел merged-/usr PATH без /bin: opkg ложно сообщал malformed IPK и timeout.
Negative/positive probe того же IPK локализовал причину. R13 изменил только child
environment и прошёл семь opkg и девять CLI cases; host PATH/devices/procfs не менялись.

Оба owned compiler/runtime roots с большими caches архивированы и удалены после
проверки evidence. CI 404, GCC OOM и bounded partial результаты сохраняют даты.
Public source pin/hosted release qualification остаются открытыми; физический
роутер USER_EXCLUDED. [Qualified compiler и SDK](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).
