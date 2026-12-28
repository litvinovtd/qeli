# Документация qeli — карта

[0.8.8 — в разработке](../../release/RELEASE_NOTES_0.8.8.md) · [Опубликованный релиз 0.8.7 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.7).

> Предварительные лабораторные замеры производительности 0.8.2 сняты с публикации. Полные исходные данные и прежние отчёты сохранены локально для внутреннего аудита. Они не являются публичным бенчмарком релиза или основанием для сравнения скорости версий.

Документация организована **по типам документов**. Русское и английское деревья имеют
одинаковую структуру, а каждый актуальный документ доступен из этой карты.

> Новичку: начните с **[Установки с нуля](manuals/GETTING-STARTED.md)**, затем откройте
> **[Конфигурацию](manuals/CONFIG.md)**. Если что-то не работает —
> **[Диагностика](manuals/TROUBLESHOOTING.md)**.

**English version → [../eng/index.md](../eng/index.md)**

## Обзор

| Документ | О чём |
|---|---|
| [README.md](README.md) | Обзор проекта: назначение, wire-режимы, криптостек и состав репозитория |

## Руководства (`manuals/`)

Практические инструкции по установке, настройке и эксплуатации.

[Короткий тест перед релизом](manuals/RELEASE-SHORT-TEST.md) — фиксированный план Linux-проверок транспортов и скорости.

[Пилот 16 октября 2026](reports/RELEASE-SHORT-PILOT-2026-10-16.md) — статус публикации и границы квалификации.

| Документ | О чём |
|---|---|
| [GETTING-STARTED.md](manuals/GETTING-STARTED.md) | Установка и первый запуск, пошагово с нуля |
| [CONFIG.md](manuals/CONFIG.md) | Полный справочник flat-INI конфигурации сервера и клиентов |
| [DIRECT-PEER.md](manuals/DIRECT-PEER.md) | Прямая связь клиентов одного профиля, настройка и проверка |
| [OPERATIONS.md](manuals/OPERATIONS.md) | Совместимость, обновление, откат, резервное копирование и firewall |
| [PANEL.md](manuals/PANEL.md) | Установка и использование веб-панели |
| [API.md](manuals/API.md) | HTTP API Qeli, методы, права доступа и примеры. Интерактивный справочник: [Русский](https://litvinovtd.github.io/qeli/api/ru/) · [English](https://litvinovtd.github.io/qeli/api/) |
| [IPV6.md](manuals/IPV6.md) | IPv4/IPv6/dual-stack, `off/manual/route/nat66`, NDP proxy и диагностика |
| [OBFUSCATION.md](manuals/OBFUSCATION.md) | Recordizer, совместимость слоёв маскировки и профили тюнинга |
| [TROUBLESHOOTING.md](manuals/TROUBLESHOOTING.md) | Диагностика подключения и справочник ошибок |
| [KEENETIC-DEPLOY.md](manuals/KEENETIC-DEPLOY.md) | Пошаговый деплой клиента на Keenetic |
| [WINDOWS-CLI.md](manuals/WINDOWS-CLI.md) | Консольный Windows-клиент: CMD, batch, PowerShell, служба и коды ошибок |
| [OPENWRT-INSTALL.md](manuals/OPENWRT-INSTALL.md) | Установка OpenWrt, UCI/LuCI, SDK и границы проверки роутеров |
| [ROUTER-INTEGRATION.md](manuals/ROUTER-INTEGRATION.md) | Режимы OpenWrt/Keenetic: скрипты или клиент, UCI/JSON, WAN, откат и пароль |

## Сценарии использования (`scenarios/`)

Готовые схемы применения с вводными данными, конфигами, проверками и восстановлением.

| Документ | О чём |
| --- | --- |
| [Каталог сценариев](scenarios/README.md) | Доступные сценарии, требования и ссылки на результаты испытаний |
| [VPS как full-tunnel VPN](scenarios/FULL-TUNNEL.md) | NAT, DNS, IPv6 и проверка блокировки без VPN |
| [IPv4 и IPv6 через один VPN](scenarios/DUAL-STACK.md) | Адресный план dual-stack, NAT66/route, DNS и проверки обеих семей при обрывах |
| [Только домашняя сеть](scenarios/HOME-LAN.md) | LAN без смены интернет-шлюза и обязательный обратный маршрут |
| [Несколько профилей](scenarios/MULTI-PROFILE.md) | Разные listeners, TUN, пулы, ключи и разрешения |
| [Основной и резервный канал](scenarios/PRIMARY-BACKUP.md) | Reality TLS и UDP QUIC с ручным переключением |
| [Раздельная маршрутизация ресурсов](scenarios/SPLIT-ROUTING.md) | include/exclude, server push и desktop route_file |
| [Мобильная и нестабильная сеть](scenarios/MOBILE-ROAMING.md) | Смена Wi-Fi/LTE, reconnect, roaming и MTU |
| [Две локальные сети](scenarios/SITE-TO-SITE.md) | Linux-шлюзы, client_subnet и site-to-site без NAT |
| [Домашний выходной узел](scenarios/EXIT-NODE.md) | Интернет других клиентов через WAN Linux-клиента |
| [Выбранные приложения](scenarios/PER-APP.md) | apps_mode/apps, матрица платформ и проверка разделения |
| [Внешний TUN или TAP](scenarios/EXTERNAL-TUN.md) | dev_attach и ответственность внешнего владельца |
| [Личные, домашние и гостевые профили](scenarios/ACCESS-PROFILES.md) | Пользователи, группы, ACL, лимиты и отзыв доступа |
| [Клиент → A → B → Интернет](scenarios/CHAINED-SERVERS.md) | Два сервера, встроенный клиент A → B, INI-hooks, root/non-root и автозапуск |

## Справочники и архитектура (`reference/`)

Технические контракты и описание текущей реализации.

| Документ | О чём |
|---|---|
| [CLIENT-CONFIG-MATRIX.md](reference/CLIENT-CONFIG-MATRIX.md) | Актуальный контракт клиентских ключей по платформам и история миграции |
| [THREAT-MODEL.md](reference/THREAT-MODEL.md) | Модель угроз, границы доверия и уровень проверенности |
| [TRANSPORT-CORE.md](reference/TRANSPORT-CORE.md) | Общее транспортное Rust-ядро, source/ABI-контракт и release gates |
| [DIRECT-PEER.md](manuals/DIRECT-PEER.md) | Как согласуется прямое соединение, как выбирается UDP или TCP и когда трафик возвращается на серверный путь |
| [REALITY-INNER-PQ.md](reference/REALITY-INNER-PQ.md) | Compact REALITY и INNER_PQ_V1: реализация и ограничения проверки |
| [IOS-ANDROID-PARITY.md](reference/IOS-ANDROID-PARITY.md) | Функциональное соответствие Android/iOS и границы Apple runtime |
| [KEENETIC-PORT.md](reference/KEENETIC-PORT.md) | Архитектура порта Keenetic и обоснование dual-arch сборки |

## Планы (`plans/`)

Актуальные направления разработки и планы реализации. Это не пользовательские инструкции.

| Документ | О чём |
|---|---|
| [ROADMAP.md](plans/ROADMAP.md) | Продуктовый и технический план развития |
| [ROAMING.md](plans/ROAMING.md) | Нормативный план реализации клиентского роуминга |
| [IPV6-IMPLEMENTATION-PLAN.md](plans/IPV6-IMPLEMENTATION-PLAN.md) | Архитектура IPv6, этапы и release gates |
| [CLIENT-CONFIG-CORE.md](plans/CLIENT-CONFIG-CORE.md) | Единый INI/URI API в Rust-ядре, удаление клиентских дублей и оставшиеся проверки |
| [MESH-ROUTING-IMPLEMENTATION-PLAN.md](plans/MESH-ROUTING-IMPLEMENTATION-PLAN.md) | Модульная маршрутизация трёх серверов, вендоронезависимый BGP/FRR, резервирование и межсерверный Direct Peer |

## Аудиты

Материалы инженерных аудитов вынесены в отдельные каталоги по версиям.
Полный список Q01–Q37 и результаты отдельных проверок находятся внутри каталога аудита,
а не в общем списке отчётов.

| Документ | О чём |
|---|---|
| [Аудит 0.8.2: каталог Q01–Q37](reports/audit-0.8.2/README.md) | Все отчёты, сгруппированные по этапам аудита |
| [Сверка документации 0.8.2](reports/audit-0.8.2/DOCUMENTATION-REVIEW.md) | Итоговая проверка документации после аудита |
| [План полного аудита](plans/FULL-SYSTEM-AUDIT.md) | Объём, критерии, стенды и история выполнения |
| [Реестр технического долга](plans/AUDIT-DEBT.md) | Обязательные исправления, проверки и принятые ограничения |

## Отчёты (`reports/`)

Общие аналитические отчёты, модель безопасности и опубликованные бенчмарки. Подробные материалы релизных аудитов доступны в разделе «Аудиты» выше.

| Документ | О чём |
|---|---|
| [OpenWrt SDK — октябрь 2026](reports/OPENWRT-SDK-2026-10.md) | Сборки OpenWrt SDK и standalone, включая проверки LLVM, исходных архивов и 32-битных ELF |
| [AUDIT.md](reports/AUDIT.md) | Актуальная модель безопасности и статус аудита |
| [0.8.6: TCP P1/P4 по 12 профилям, 10 декабря 2026](reports/RELEASE-086-TCP12-2026-12-10.md) | 96 TCP-окон IPv4/IPv6 в обоих направлениях, сравнение с 0.8.5 и ограничения замера |
| [0.8.5: скорость 12 профилей, 25 ноября 2026](reports/RELEASE-085-SPEED12-2026-11-25.md) | 96 TCP-окон, 48 подтверждённых UDP-ступеней и отдельный A/B UDP-QUIC IPv6 download; границы стенда |
| [Android: исключения приложений, проверка #161](reports/ANDROID-APP-EXCLUSION-ISSUE-161-2026-11-25.md) | Пассивная видимость TUN, проверка HTTPS/сокетов и действие системной блокировки на Android 14 |
| [0.8.4: скорость всех 12 профилей, 1 ноября 2026](reports/RELEASE-084-SPEED12-2026-11-01.md) | Ранний кандидат amd64 SHA2a527ccd, required/opportunistic: TCP P4 и UDP600 IPv4/IPv6 up/down, n=1; raw, потери, retransmits и восстановление ВМ |
| [0.8.4: timed против opportunistic, 1 ноября 2026](reports/RELEASE-084-TIMED-COMPARISON-2026-11-01.md) | Тот же SHA, required, 12 профилей; скорость, потери, retransmits/TUN drops и ограничения продолжения после остановки ВМ |
| [Три повтора с буферами, 31 октября 2026](reports/RELEASE-SHORT-BUFFERS-REFERENCE-2026-10-31.md) | 120 окон; эталон всей матрицы не принят |
| [Пилот socket buffers, 31 октября 2026](reports/RELEASE-SHORT-BUFFERS-PILOT-2026-10-31.md) | 40 окон; проверка обвязки, не допуск релиза |
| [Паритет Android/iOS, 28 октября 2026](reports/IOS-ANDROID-PARITY-2026-10-28.md) | Матрица функций, исправления, portable/native тесты и NOT_RUN Apple |
| [DPI-AUDIT.md](reports/DPI-AUDIT.md) | Анализ обнаружимости DPI и меры устранения |
| [BENCHMARK.md](reports/BENCHMARK.md) | Методика нагрузочного тестирования и замеры по режимам |
| [Цепочка C → A → B, 30 октября 2026](reports/CHAINED-SERVERS-2026-10-30.md) | Независимые C/T, отказы, реальные reboot A/B и границы квалификации |
| [Цепочка через INI-хуки, 30 октября 2026](reports/CHAINED-SERVERS-HOOKS-2026-10-30.md) | 17 сценариев: повторное применение без дублей, рестарты, обрыв связи и reboot A/B |
| [Цепочка 0.8.4: reconnect и автозапуск панели](reports/CHAINED-SERVERS-084-2026-10-30.md) | Повтор post_up, один клиентский процесс, 9 сценариев и reboot A/B без отдельной клиентской службы |
| [Qeli 0.8.0: 34 VPN-режима](reports/benchmarks/vpn_protocol_benchmark_repeat_2026-09-01.md) | Полный датированный сравнительный прогон, CPU/RSS и ограничения интерпретации |
| [Qeli 0.8.6 и FPTN 0.4.6](reports/benchmarks/qeli_086_vs_fptn_046_2026-12-13.md) | TCP P1/P4, UDP-потолки и CPU на одном стенде |
| [Qeli 0.8.7 Beta: пропускная способность Linux amd64](reports/benchmarks/qeli_0.8.7_linux_amd64_throughput_68e200b1_2026-12-18.md) | 12 профилей, TCP P1/P4, UDP-потолки, IPv4/IPv6 и SHA `68e200b1` |
| [Qeli dev: оптимизации ядра на Linux amd64](reports/benchmarks/qeli_dev_linux_amd64_core_355321ba_2026-12-21.md) | Смешанная нагрузка, UDP-потолок и задержка на коммите `355321ba`, не замер релиза |
| [Qeli 0.8.8: пропускная способность Linux amd64](reports/benchmarks/qeli_0.8.8_linux_amd64_throughput_1a2d1782_2026-12-27.md) | 12 профилей, TCP P1/P4, UDP-потолки, потери и SHA `1a2d1782` |
| [Qeli 0.8.8 и 0.8.7: сравнение](reports/benchmarks/qeli_0.8.8_vs_0.8.7_linux_amd64_2026-12-27.md) | Изменение скорости и дропов на Гбит, ограничения сравнения |
| [COMPARISON.md](reports/COMPARISON.md) | Сравнение с WireGuard, OpenVPN и V2Ray |

## Технологии и измерения

Назначение механизмов, их взаимодействие и датированные инженерные проверки.

| Раздел | О чём |
| --- | --- |
| [Технологии и измерения](reference/TECHNOLOGIES.md) | Каталог механизмов и правила размещения новых материалов |
| [Recordizer](reference/RECORDIZER.md) | PACKET_MUX_V1, путь данных, согласование и ограничения |
| [Пакетная запись TCP FakeTLS: A/B 0.8.7](reports/benchmarks/faketls_legacy_socket_batch_2026-12-13.md) | TCP/UDP, CPU, RTT и дропы; почему дефолт только для Linux с `Recordizer off` |
| [UDP-буферы Linux](manuals/UDP-BUFFERS.md) | Auto и фактические размеры: [готовность](reports/UDP-BUFFERS-READY-2026-10-31.md), [установка и defaults](reports/UDP-INSTALL-DEFAULTS-2026-10-31.md), [.deb и reboot](reports/DEB-AUTO-REBOOT-2026-10-31.md) |
| [Recordizer: задержки и низколатентный режим, 26–29 октября](reports/benchmarks/recordizer_latency_2026-10-29.md) | A/B off/required и timed/opportunistic, графики RTT/jitter/скорости, компромисс около 8–9% FakeTLS upload |
| [Qeli 0.8.8: пинг, UDP RTT и CPU с Recordizer](reports/benchmarks/recordizer_latency_0.8.8_1a2d1782_2026-12-29.md) | UDP-QUIC и UDP-FakeTLS: off и opportunistic без фона и при 500 Мбит/с |
| [Recordizer: временной рисунок и распознаваемость, 29 октября](reports/benchmarks/recordizer_masking_pilot_2026-10-29.md) | Пилот timed/opportunistic и H2-контроль, графики корреляции/ROC; не оценка промышленного DPI |
| [Required и off на 12 профилях 20 октября 2026](reports/benchmarks/recordizer_required_off_2026-10-20.md) | Инженерный n=1 прогон одной сборки 0.8.2; не публичный бенчмарк релиза |

## Архив (`archive/`)

Зафиксированные исторические документы сохранены для прослеживаемости и не обновляются как
актуальные инструкции. Начните с **[карты архива](archive/README.md)**.

### Завершённые планы и design logs

| Документ | Зафиксированный контекст |
|---|---|
| [ROADMAP-HISTORY.md](archive/plans/ROADMAP-HISTORY.md) | История приоритетов и результатов |
| [REFACTOR-PLAN.md](archive/plans/REFACTOR-PLAN.md) | Завершённый план и журнал устранения production-дублей |
| [DESIGN-remaining.md](archive/plans/DESIGN-remaining.md) | Снимок разработки REALITY от июня 2026 |
| [RELEASE-FIXES.md](archive/plans/RELEASE-FIXES.md) | Исторический план стабилизации ранних pre-1.0 релизов |

### Исторические аудиты

| Документ | Дата |
|---|---|
| [AUDIT-2026-06-10.md](archive/audits/AUDIT-2026-06-10.md) | 2026-06-10 — аудит безопасности и надёжности |
| [AUDIT-2026-06-11.md](archive/audits/AUDIT-2026-06-11.md) | 2026-06-11 — разбор внешнего аудита и исправления |
| [AUDIT-2026-06-11-external2.md](archive/audits/AUDIT-2026-06-11-external2.md) | 2026-06-11 — разбор второго внешнего аудита |
| [AUDIT-2026-06-12.md](archive/audits/AUDIT-2026-06-12.md) | 2026-06-12 — аудит и исправления для 0.7.1 |

## Документация клиентов (рядом с кодом)

| Клиент | Документ |
|---|---|
| Windows GUI / CLI | [GUI](../../qeli-win/README.md) · [CMD / PowerShell](manuals/WINDOWS-CLI.md) |
| macOS | [qeli-mac/README.md](../../qeli-mac/README.md) |
| iOS ⚠️ | [qeli-ios/README.md](../../qeli-ios/README.md) · [MDM-шаблоны](../../qeli-ios/MDM/README.md#ru) — реализован полностью, но **на устройстве не проверялся** и не выпускается |
| Роутеры (OpenWrt) | [qeli-openwrt/README.md](../../qeli-openwrt/README.md) · Keenetic: [KEENETIC-DEPLOY.md](manuals/KEENETIC-DEPLOY.md) |
| Android | [qeli-android/README.md](../../qeli-android/README.md) |
| Linux CLI | [GETTING-STARTED §8.2](manuals/GETTING-STARTED.md) |

## Вне этого каталога

- **[../../CHANGELOG.md](../../CHANGELOG.md)** — все изменения по версиям.
- **[../../release/RELEASE_NOTES_0.8.1.md](../../release/RELEASE_NOTES_0.8.1.md)** — двуязычное
  описание закрепления архитектуры 0.8, практический результат для пользователей, порядок
  обновления, артефакты и проверка релиза.
- **[../../release/RELEASE_NOTES_0.8.0.md](../../release/RELEASE_NOTES_0.8.0.md)** — dev-миграция
  Reality/H2, значения по умолчанию, порядок обновления и проверка.
- **[../../release/dpi_audit_dev_0.8.0_h2_2026-08-26/REPORT.md](../../release/dpi_audit_dev_0.8.0_h2_2026-08-26/REPORT.md)** — датированный H2 PCAP/DPI-результат и ограничения.
- **[../../release/RELEASE_NOTES_0.7.16.md](../../release/RELEASE_NOTES_0.7.16.md)** — двуязычный
  выпускной документ `0.7.16` и влияние обновления.
- **[../../SECURITY.md](../../SECURITY.md)** — политика безопасности и приём отчётов.
- **[../../CONTRIBUTING.md](../../CONTRIBUTING.md)** — как участвовать в разработке.
- **[../../release/docker/README.md](../../release/docker/README.md)** — запуск сервера в Docker.

- [Размер клиентской TUN-очереди Linux](reports/TUN-QUEUE-SIZE-2026-10-16.md) — 16 October 2026.
- [Linux 0.8.2: TCP/UDP на идентифицированном бинарнике](reports/LINUX-LAB-0.8.2-2026-10-17.md) — стенд, настройки и границы замеров 17 октября.
- [Диагностика остаточных TUN drops](reports/TUN-READER-0.8.2-2026-10-18.md) — 18 октября; причина не объявлена установленной.
- [N04: причина TUN drops и исправление Linux UDP reader](reports/TUN-N04-0.8.2-2026-10-19.md) — 19 октября; A/B, очередь 1000/2000 и оставшиеся ограничения.
