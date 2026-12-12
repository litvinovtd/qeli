# Qeli 0.8.7 Beta — in development

[English](#english) · [Русский](#русский)

## Русский

Версия 0.8.7 в разработке и ещё не опубликована. Для установки используйте
[опубликованный релиз 0.8.6 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.6).

- После частичного запуска служба Windows сохраняет состояние, необходимое для очистки firewall и адаптера.
- OpenWrt сохраняет действующий INI при ошибке обновления firewall.
- API получает страницу сессий и сводные счётчики от обработчика VPN. Запись базы
  пользователей выполняется в пуле для блокирующих операций.
- Android повторяет неудачное удаление отчёта. iOS реже опрашивает пустую очередь
  и обновляет статистику в простое.
- Direct Peer ищет кандидатов по VPN-адресу и IPv4-префиксу перед проверкой разрешения.

## English

Version 0.8.7 is in development and has not been published.
For installations, use the [published 0.8.6 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.6).

- Windows retains responsibility for firewall and adapter cleanup after a partial service start.
- OpenWrt preserves the active INI when firewall synchronization fails.
- The API receives session pages and aggregate counters from the VPN worker. User
  database mutations run in the blocking task pool.
- Android retries failed report deletion. iOS polls the empty receive queue and
  publishes idle statistics less frequently.
- Direct Peer indexes VPN addresses and IPv4 prefixes before checking the grant.
