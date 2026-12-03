# Qeli 0.8.6 Beta — в разработке / in development

## Русский

Разработка 0.8.6 началась. Версия ещё не выпущена, а состав изменений будет
уточняться по мере разработки. Для установки используйте
[опубликованную 0.8.5 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.5).

В разрабатываемой 0.8.6 экспериментальная прямая связь доступна в штатных
сборках Linux amd64/arm64 и Android. Для пары одного TUN-профиля Qeli использует
проверенный UDP, затем TCP, затем пересылку через сервер. Настройка выключена
по умолчанию. Android показывает текущий путь в журнале и сохраняет его счётчики в отчёте. [Как включить и проверить](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/ru/manuals/DIRECT-PEER.md).

## English

Development of 0.8.6 has started. This version has not been released; the notes
will be updated as changes land. For installation, use the
[published 0.8.5 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.5).

The 0.8.6 development builds for Linux amd64/arm64 and Android include
experimental direct connections. A pair within one TUN profile uses verified UDP,
then TCP, then server forwarding. It is disabled by default. Android shows direct path changes in the log and includes counters in the diagnostic report.
[Setup and verification](https://github.com/litvinovtd/qeli/blob/v0.8.6/docs/eng/manuals/DIRECT-PEER.md).
