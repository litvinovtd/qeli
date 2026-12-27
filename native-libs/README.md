# native-libs — нативные зависимости сборок qeli-клиентов

Централизованная копилка нативных библиотек, которые встраиваются в клиентские
приложения. Раньше они лежали по разным местам (`qeli-android/.../jniLibs`,
`qeli-win/QeliWin/native`, `qeli-mac/QeliMac/native`, `wintun/`) — здесь собраны
в одном месте для обзора и переиспользования.

> **Это копии.** Каждый build-стек читает либу из СВОЕЙ папки (см. колонку
> «потребляется»). При обновлении либы клади и туда, и сюда (либо синкай отсюда).
> Источник Rust-кода — локальная `qeli/`; штатные скрипты каждый раз полностью синхронизируют
> его в собственные `/var/tmp/qeli-native-repro/desktop-source` и
> `/var/tmp/qeli-native-repro/android-source` на VM302 перед сборкой. Каталоги исходников
> работающих сервисов не используются.

Предыдущая [сверка 7 октября 2026](../docs/ru/reports/audit-0.8.2/AUDIT-Q25-NATIVE-REBUILD.md): четыре свежих независимых A/B, все копии/SHA и PROVENANCE PASS; Windows C ABI и Android JNI проверены на пересобранных библиотеках. Mac runtime остаётся исключённым пользователем.

Историческая [квалификация 8 октября, F451–F454](../docs/ru/reports/audit-0.8.2/AUDIT-Q34-DEPENDENCY-POLICY.md): source1751a44f, свежие независимые A/B четырёх native targets, export gates/14SHA/copies/provenance и Windows ABI22 PASS. В пакет входят Rust dependency/CI policy и PEM TLS; Linux unit2445+60ignored/CLI5/14HTTPS/feature/release-checks PASS. Reproducibility проверена внутри собственного CargoHome; новый Android полный runtime и Mac/iOS runtime не заявлены. Q34 остаётся IN_PROGRESS; [завершённый Q33](../docs/ru/reports/audit-0.8.2/AUDIT-Q33-COMPLETION.md) сохранён.

## Содержимое

Нативные библиотеки кандидата 0.8.8

Данные о поставляемых копиях Windows x64, macOS universal2 и Android
arm64-v8a/x86_64 приведены в [PROVENANCE](PROVENANCE) и файлах
[воспроизводимости](reproducibility/). Они фиксируют точный исходный коммит
для записанной сборки. После изменений исходников совместимость и хеши
нужно снова сверить с кандидатом выпуска.

Предыдущая квалификация 0.8.6 для среза `5f84cb6d7d727ad397f738f30a5822ab4e14ab01`
(дайджест `4654a125946fe6cfac1385e8bde228316bf123f9859796aec73db330adf25c27`).
Два независимых прохода дали совпадающие байты для каждой библиотеки. Проверены
экспорты C ABI/JNI, обе архитектуры universal2 и копии, которые используют клиенты.

Предыдущая нативная квалификация 0.8.5:
Windows x64, macOS universal2 и Android arm64-v8a/x86_64 из
`e1706f977e1d27e9dfd7075c702ab9857f0ddbce` (source digest `182aa5fb5092b49c380207e107009b319d9b3a5bc46433ead9213c2832d3f876`).
В каждой паре независимых A/B-сборок совпали байты, проверены экспорты C ABI/JNI
и копии, которые потребляют клиенты. Это не сетевая сертификация релизного комплекта.

Предыдущая квалификация 12 ноября 2026 для 0.8.5 после обновления зависимостей
[#212](https://github.com/litvinovtd/qeli/pull/212) и [#215](https://github.com/litvinovtd/qeli/pull/215):
Windows x64, macOS universal2 и Android arm64-v8a/x86_64 собраны из чистого коммита
`8b96ffab6b2913b15aa9e15170f5ce5630c7ae4e` с обновлённым каталогом лицензий,
source digest `5fb9c4e4d7bdfb0549cda2d0d2e09a0dae2b7311ea346136b687ec8ceca74705`.
Независимые A/B-сборки и проверки экспортов прошли для всех четырёх ядер на .10.
Это квалификация нативных библиотек, не публикация релиза.

Предыдущая квалификация 9 ноября 2026 для 0.8.5 после аудита Rust/OpenWrt:
Windows x64, macOS universal2 и Android arm64-v8a/x86_64 пересобраны из source cut
`724d24a493fbaba7aff29c526cf54ea3c39c7485`, source digest `e71f3435c13396d42453bda80268c676a8f95750ef34da453ad0fce3ff060426`.
Все четыре независимые A/B-пары совпали побайтово; проверены полный C ABI 1.17,
Android JNI, обе macOS-архитектуры и ad-hoc подписи, canonical/consumed копии,
SHA-256 и provenance. Windows DLL прошла восемь реальных импортов конфигурации C ABI.
Ядра включают автоматический PMTU retry на действующем сокете, сохранение приёма
после асинхронного ICMP и прогрев очереди кандидата до платформенного COMMIT_PATH.
Строгая FFI-матрица Windows/macOS/Android/Linux, server-only и полный Clippy прошли;
запрет предупреждений сохранён. Это квалификация сборок/ABI, не физический runtime
всех платформ и не публикация релиза. Предыдущие результаты сохранены ниже.

Предыдущая квалификация 8 ноября 2026 для 0.8.5 после исправлений аудита: Windows x64,
macOS universal2 и Android arm64-v8a/x86_64 пересобраны из чистого source cut
`df9f58b31e14920040ab73633edd180ad43ed79e`, source digest
`7ec1d912ad6e5e1bdf8415c573c7b3fff8902963b6d1a7fab9befa2114858b82`.
Все четыре независимые A/B-пары совпали побайтово. Проверены полный C ABI 1.17,
Android JNI, обе macOS-архитектуры, install name/UUID/ad-hoc CodeDirectory,
canonical/consumed копии и manifest SHA-256. Windows DLL дополнительно прошла
восемь реальных C ABI импортов TCP/UDP-профилей с `udp_payload_size`.
Ядра включают согласование ручного UDP-потолка в AUTH, безопасный EMSGSIZE retry,
сохранение восстановления carrier при Recordizer off и исправленный бюджет TCP-пробы.
Изолированный регрессионный сценарий подтвердил сохранение PID, TUN и открытого
TCP-сеанса при отказе старого UDP-сокета; 54 config-editor интеграционных теста прошли.
Первый A/B-кандидат `b4d6f35d` сохранён в истории коммита `3747660b` и заменён после
дополнительной поправки восстановления carrier. Прямые лабораторные проверки
не заменяют платформенные сборки/тесты приложений в CI и физические испытания.
Это пересборка dev; публикация релиза не выполнялась.

Предыдущая релизная пересборка 1 ноября 2026 для 0.8.4: Windows x64, macOS universal2 и
Android arm64-v8a/x86_64 собраны штатными скриптами из чистого производственного
source cut `792f4f6c`, source digest
`aae2ac0d9e50bae45d6550eee327cb74fcc18b43f053eb3d7e19461560c6588b`.
Все четыре независимые A/B-пары совпали побайтово. Проверены полный C ABI 1.17,
Android JNI, обе macOS-архитектуры, install name/UUID/ad-hoc CodeDirectory,
canonical/consumed копии и 14 SHA-256. Обновлены [provenance](PROVENANCE) и
[desktop](reproducibility/desktop.json)/[Android](reproducibility/android.json)
evidence. Ядра включают текущие compact REALITY/INNER_PQ_V1 и настройки клиентов.
После исправления client-only полей внутреннего PQ-обмена для server-only сборки
выполнены новые A/B-проходы, а не перенос доказательств первого кандидата.
Проверки server/client-only с `-D warnings`, форматирование, обе Clippy-конфигурации,
полный Rust-набор и дополнительные FFI/config-editor тесты прошли.
Это квалификация сборки и экспортов, не физические Windows/macOS/Android/iOS
испытания и не заявление о публикации релиза. Runtime-приёмка итогового Linux ELF
записывается отдельно в [сертификации 0.8.4](../release/certification/0.8.4.json).

Первый кандидат 1 ноября из `ab9bb34f` с digest
`601030fadd2b5f96a2b963d63c818cf52820ae60f7a0481d43d73f13fe7d7742`
сохранён в [истории первого кандидата](https://github.com/litvinovtd/qeli/tree/62631f3c9ca5603f4b70bdafb33dc316f2eacadf/native-libs/reproducibility),
но не является текущей квалификацией.

Предыдущая пересборка 31 октября — 1 ноября 2026 для CI после изменений UDP-буферов и
default Recordizer: Windows x64, macOS universal2 и обе Android ABI собраны
на **VM302 (`qeli-build`)** из чистого commit `39ee7747`, source digest
`785b238b566e5f709602ab193aa996c9515751e77a1dc74230aa83ac3a5d75ed`.
Все четыре независимые A/B-пары совпали побайтово; проверены ABI 1.17 exports,
Android JNI, обе macOS-архитектуры, install name, UUID и ad-hoc подписи, а также
canonical/consumed копии. Использованы закреплённые функции штатного рецепта с
SSH и путями инструментов на VM302, без обращения к прежним `.10/.11`.
Raw сборок и первых отказов: `/opt/qeli-native-ci-39ee7747-20261031-r02` и
`/opt/qeli-native-ci-3a623548-20261031-r01` на VM302. Первый отказ минимальной
Windows FFI-сборки (`socket_diagnostics` unused при `-D warnings`) сохранён;
метод ограничен Linux CLI/server и тестами, запрет предупреждений не ослаблен.
[Desktop evidence](reproducibility/desktop.json) и
[Android evidence](reproducibility/android.json) относятся к этому срезу.
Это воспроизводимость сборки и проверка ABI, не новая runtime-квалификация
Windows/macOS/Android и не замер скорости. Mac cross-build через Zig завершился
с предупреждением об отсутствии Xcode SDK на Linux. Linux server assets и
`release/dist` этой операцией не заменялись; релиз не публиковался.

Предыдущая пересборка 31 октября 2026 для `dev` 0.8.4 после сжатия CLI-лицензий:
Windows x64, macOS universal2 и обе Android ABI собраны из одного чистого
source cut `32312291`, source digest
`8e5226ae18230e9058c662be4a5d5311f382861a2491491ad857c29855a9aac0`.
Независимые A/B совпали побайтово; проверены ABI 1.17 exports и canonical/consumed пары.
Все четыре бинарника также совпали с предыдущим набором из `7a949489`: CLI-декодер
не входит в FFI. Это результат свежей полной A/B-пересборки, а не переноса старого
evidence на новый digest. Windows managed conformance self-test с этой DLL
завершился `ALL PASS` (671 проверка), включая отсутствие
аллокаций текста при повторном чтении неизменного лога (0 B в измеренном цикле).
Результаты сборок: [desktop](reproducibility/desktop.json) и
[Android](reproducibility/android.json). Это обновление native cores, не публикация
релиза и не замена отдельным физическим Mac/Android/iOS runtime-проверкам.

Предыдущая пересборка 17 октября 2026 после интеграции `tun.tx_queue_len` в `dev`:
четыре свежих независимых A/B и проверка экспортов/копий прошли; source digest —
`42672aca87de8e95b2e289cad35b576196f88e92874d121e1804e7845152976b`.
[Идентификаторы native и SDK source cut](../release/certification/evidence/integrated-source-build-20261017.json).
Это проверка ядер и экспорта исходников; квалификация приложений и Linux runtime
фиксируется отдельно, физические платформенные проверки этим не объявляются выполненными.

Текущий ABI общего Rust-клиента — **1.17** (`qeli/src/transport_core/mod.rs`),
включая versioned carrier diagnostics. API редактора конфигурации добавлен в ABI 1.16.
Проверяемые SHA-256 каждой canonical/consumed пары записаны в
[SHA256SUMS](SHA256SUMS), соответствие исходникам — в
[PROVENANCE](PROVENANCE), а два независимых прохода сборки — в
`reproducibility/{desktop,android}.json`. После любой правки Rust-исходников
или build-рецептов эти проверки обязаны выполняться заново.

| Файл | Таргет | Потребляется |
|---|---|---|
| `android/arm64-v8a/libqeli.so` | aarch64-linux-android | `qeli-android/app/src/main/jniLibs/arm64-v8a/` → APK |
| `android/x86_64/libqeli.so` | x86_64-linux-android | `qeli-android/app/src/main/jniLibs/x86_64/` → APK |
| `windows-x64/qeli.dll` | x86_64-pc-windows-gnu | `qeli-win/QeliWin/native/qeli.dll` → EmbeddedResource |
| `macos-universal/libqeli.dylib` | universal2 (arm64+x86_64) | `qeli-mac/QeliMac/native/libqeli.dylib` → `.app` Content |
| `third-party/windows-x64/wintun.dll` | x86_64 | `qeli-win/QeliWin/wintun/wintun.dll` |
| `third-party/windows-x64/windivert/WinDivert.dll` и `WinDivert64.sys` | x86_64 | `qeli-win/QeliWin/windivert/` |

Все четыре first-party библиотеки собираются из одного Rust-крейта `qeli`
с `--no-default-features --features transport-core-ffi,experimental-peer-client`;
серверный/web stack в них не входит. Экспортная поверхность содержит
6 Reality C ABI, `qeli_config_request` (чистый API редактора INI) и
23 `qeli_client_*` на macOS и Android. На Windows — 24 `qeli_client_*`,
в том числе `qeli_client_set_windows_peer_policy` для точечных правил Direct Peer
при kill switch. Android дополнительно требует 22 `Java_com_qeli_TransportCore_*`.
Платформенные приложения хранят интерфейс, системные разрешения и TUN;
общее ядро выполняет parsing/policy, transport, handshake и data plane.
Исходный `qeli/src/client` Linux `rp_filter` код компилируется только для Linux
и не меняет API этих библиотек, но изменение общего исходного дерева всё равно
требует новой подтверждённой A/B сборки и provenance. iOS XCFramework
собирается отдельно с macOS/Xcode и не хранится в этом каталоге.

## Как собрать (VM302, закреплённые инструменты)

Штатный путь требует чистых и закоммиченных `qeli/src`, `Cargo.toml`, `Cargo.lock`
и рецептов. Обе группы строятся последовательно на `qeli-build` VM302
(`root@192.168.50.81`), с проверкой host key и SSH-ключом
`C:\Users\litvi\.ssh\id_ed25519`, без пароля. Инструменты закреплены в
`/opt/qeli-release-dev-083-20261021/tools`. Старые `.10/.11` не используются;
упоминания выше относятся только к историческим квалификациям.

```powershell
python scripts/build_native_libs_p4.py   # qeli.dll + universal2 libqeli.dylib
python scripts/build_android_so_11.py    # arm64-v8a + x86_64 libqeli.so
```

Оба скрипта используют один контракт `qeli-native-repro-v1`:

1. фиксируют commit, source digest и `SOURCE_DATE_EPOCH`, проверяют чистоту исходников;
2. до очистки прошлых pass roots требуют минимум 8 GiB свободного места на `/var/tmp`;
   при недостатке места или ошибке inventory ничего не удаляют. Проверяют exact Rust 1.97.0; дополнительно desktop — Zig 0.13.0,
   cargo-zigbuild 0.23.0, GNU ld 2.44 и apple-codesign 0.29.0, Android — NDK
   26.3.11579264 и cargo-ndk 4.1.2; необходимые Rust targets ставятся идемпотентно;
3. полностью синхронизируют локальный Rust source в изолированные каталоги VM302;
4. дважды собирают `--locked --jobs 1` с `CARGO_INCREMENTAL=0`, `panic=unwind`, remap исходного пути
   и разными чистыми `CARGO_TARGET_DIR` (`a`/`b`); после сохранения конечного файла тяжёлый
   target-кэш прохода удаляется, чтобы A/B укладывался в свободное место лабы;
5. требуют byte-identical SHA256 для A/B и полный export gate (6 Reality + 23 client;
   Android дополнительно 22 JNI). Для macOS до ad-hoc подписи нормализуются случайный
   `LC_UUID` и недопустимый нестабильный Zig 0.13 GOT-index, install name закреплён как
   `@rpath/libqeli.dylib`;
6. только после этого атомарно заменяют canonical/consumed копии и создают
   `native-libs/reproducibility/{desktop,android}.json`.

SSH/SFTP, ограниченный source-sync, проверка удалённого SHA256 и атомарный pull реализованы
один раз в `scripts/native_lab.py`; обязательные A/B-проходы — в `scripts/native_repro.py`.
CI запускает regression/unit-тесты этих контрактов, включая отказ до записи при несовпадении хеша,
запрет destination вне репозитория, строгий toolchain и гарантию, что выполняются оба прохода
`a` и `b`, а также точное совпадение распознаваемых ключей конфигурации Rust/Android/
Windows/macOS/iOS.

На сервере с недостатком места сначала сохраните результаты предыдущих прогонов и
освободите только проверенные неиспользуемые временные каталоги. Скрипты не выполняют
общую очистку SDK, registry, toolchains или чужих данных. Desktop и Android используют
разные source/pass roots; одновременные запуски одной группы на одном сервере пока не
поддерживаются. Один Cargo job ограничивает параллелизм, но не обещает верхний предел RSS.

Раньше desktop-скрипт не синхронизировал локальный source и не забирал результат: он мог
собрать случайно оставшееся `/opt/qeli-src`, а затем позволить записать текущий digest против
чужих бинарников. Теперь `provenance.py --update` проверяет обе A/B-evidence, финальные файлы,
source digest и закреплённые версии и отказывается менять [PROVENANCE](PROVENANCE), если хотя
бы одно условие нарушено. После **обоих** lab-скриптов:

```
bash native-libs/verify.sh --update
python native-libs/provenance.py --update
```

APK после native gate собирается `scripts/rebuild_apk.py [--release]`: он использует уже
проверенные `jniLibs/*.so`, одним удалённым preflight создаёт каталоги синхронизации,
собирает unit tests + APK, проверяет подпись release-варианта и забирает файл только после
сверки удалённого SHA256, не затирая native cores. `scripts/build_mac_universal.py` так же
проверяет canonical dylib, пакетно подписывает и инспектирует каждый Mach-O и атомарно
забирает universal ZIP по SHA256. Каждый запуск Mac packager использует собственный remote workspace:
оба self-contained TAR и metadata передаются с SHA-проверкой, общий кэш не используется.
Unsafe TAR/stale canonical dylib отклоняются до SSH; соединения закрываются при ошибках.
Remote workspace сохраняется для диагностики; локальный ZIP заменяется только после SHA gate.
Если verified remote SHA256 уже совпадает со всеми локальными копиями, итоговый бинарник/ZIP
также не передаётся повторно.

### wintun.dll
Сторонняя, официальный Wintun **0.14.1** с https://www.wintun.net (WireGuard),
SHA-256 `E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE`.
Не пересобираем. Windows CI выполняет `scripts/verify_windows_drivers.ps1`: проверяет
FileVersion обеих копий, SHA-256 и валидную Authenticode-подпись `WireGuard LLC`
(certificate thumbprint `DF98E075A012ED8C86FBCF14854B8F9555CB3D45`). Замена бинарника требует
явного обновления версии, хеша и signer pin после проверки официального upstream archive.

### WinDivert (WinDivert.dll + WinDivert64.sys)
Сторонняя, официальный релиз 2.2.2 с https://reqrypt.org/windivert.html
(LGPL-3.0 OR GPL-2.0). Не пересобираем. NOTICE/LICENSE находятся в
`third-party/windows-x64/windivert/`. После замены обеих копий выполнить
`bash native-libs/verify.sh --update`.
