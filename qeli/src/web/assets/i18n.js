/* qeli panel i18n — DOM-translation layer.
 *
 * Localisation without rewriting every template string: the panel ships in
 * English; this walks the rendered DOM and swaps text/placeholder/title against a
 * per-language dictionary keyed by the exact English string (HTML entities are
 * already decoded in the live DOM, so keys use & < > etc.). Missing keys fall
 * back to English, so a partial dictionary is safe. A MutationObserver keeps
 * Alpine-rendered content translated. PATTERNS handle interpolated counters.
 *
 * Add a language: append it to LANGS and add a dictionary under DICT (+ optional
 * PATTERNS). That's it.
 */
(function () {
  const LANGS = [
    { code: 'en', name: 'English' },
    { code: 'ru', name: 'Русский' },
  ];

  function detailNotice(label) {
    return (_, reason) => label + ': ' + tr(reason, false);
  }

  // Regex fallbacks for strings with embedded values (tried after exact match).
  const PATTERNS = {
    ru: [
      [/^mbps must be a whole number between 0 and (\d+) \(got (.+)\)\. Use 0 to inherit the group limit\.$/, "Укажите целое число от 0 до $1 в поле mbps. Получено: $2. Значение 0 включает лимит группы."],
      [/^IP (.+) unblocked(?: \(panel\))?$/, "IP-адрес $1 разблокирован"],
      [/^IP (.+) was not blocked(?: \(panel\))?$/, "IP-адрес $1 отсутствует в списке блокировки"],
      [/^'(.+)' is not a valid IP address$/, "Недопустимый IP-адрес «$1»"],
      [/^cleared (\d+) blocked\/penalized IP\(s\)(?: \(panel\))?$/, "Сняты блокировки и ограничения с IP-адресов ($1)"],
      [/^connect (.+):(\d+): (.+)$/, "Не удалось подключиться к $1:$2: $3"],
      [/^invalid TLS host '(.+)'$/, "Недопустимое имя хоста TLS «$1»"],
      [/^cannot load (\/etc\/qeli\/notify\.ini): (.+)$/, "Не удалось загрузить настройки уведомлений из $1: $2"],
      [/^`systemctl` is not installed, so "Apply & Restart" cannot restart (.+)\. Restart the qeli process the way your init system does; profile \/ data-plane changes can be applied with the worker restart\.$/, "На сервере нет systemctl. Перезапустите службу $1 средствами вашей системы инициализации. Для настроек профилей можно перезапустить обработчик."],
      [/^The panel runs as '(.+)', and polkit did not authorise it to restart ([^ ]+)\. The rule may be missing, invalid, or target a different service user\/unit\..+$/, "Polkit отклонил перезапуск $2 от имени «$1». Установите или обновите правило командой `sudo qeli install-polkit --user $1 --unit $2` и повторите перезапуск из панели. Для проверки используйте `sudo -u $1 systemctl restart $2`. Для немедленного перезапуска используйте `sudo systemctl restart $2`."],
      [/^SERVER KEY MISMATCH for (.+) — possible MITM attack! Remove the old pin only after verifying an intentional server-key rotation$/, "Ключ сервера $1 не совпадает с сохранённым. Возможна подмена. Подтвердите смену ключа сервера перед удалением старого ключа."],
      [/^SERVER KEY MISMATCH — possible MITM attack!\s+Expected: (.+)\s+Received: (.+)$/, "Ключ сервера не совпадает с ожидаемым. Возможна подмена. Ожидался $1, получен $2."],
      [/^REALITY authentication failed: (.+); verify the pinned server key, short_id, and that client\/server clocks differ by no more than ±120 seconds$/, "Не удалось пройти аутентификацию REALITY: $1. Проверьте закреплённый ключ сервера, short_id и разницу часов клиента и сервера. Она должна быть не больше 120 секунд."],
      [/^tls handshake: ([\s\S]+)$/, detailNotice("Ошибка рукопожатия TLS")],
      [/^tls config: ([\s\S]+)$/, detailNotice("Ошибка настройки TLS")],
      [/^write: ([\s\S]+)$/, detailNotice("Ошибка отправки")],
      [/^read: ([\s\S]+)$/, detailNotice("Ошибка чтения ответа")],
      [/^kicked (.+) \((\d+) session\(s\)\)$/, "Сессии пользователя «$1» разорваны ($2)"],
      [/^user '(.+)' not connected$/, "У пользователя «$1» нет активных сессий"],
      [/^user '(.+)' not found in users file$/, "Пользователь «$1» не найден в файле пользователей"],
      [/^user '(.+)' disabled — (\d+) session\(s\) kicked$/, "Пользователь «$1» отключён. Разорвано сессий: $2."],
      [/^disable update for '(.+)' could not be confirmed; (\d+) current session\(s\) were kicked \((.+)\)$/, "Не удалось подтвердить отключение пользователя «$1». Разорвано сессий: $2. Причина: $3"],
      [/^limits for '(.+)' updated$/, "Лимиты пользователя «$1» обновлены"],
      [/^limit update could not be confirmed \((.+)\)$/, "Не удалось подтвердить обновление лимита: $1"],
      [/^usage counter reset for '(.+)'$/, "Счётчик трафика пользователя «$1» сброшен"],
      [/^usage reset was published, but its durability could not be confirmed: (.+)$/, "Счётчик сброшен. Не удалось подтвердить сохранение на диск: $1"],
      [/^usage counter was not reset because it could not be persisted: (.+)$/, "Счётчик не сброшен из-за ошибки записи: $1"],
      [/^bandwidth for (.+) set to (\d+) Mbps$/, "Лимит скорости пользователя «$1» установлен на $2 Мбит/с"],
      [/^personal bandwidth override cleared for (.+)$/, "Индивидуальный лимит скорости пользователя «$1» снят. Действует лимит группы, если задан."],
      [/^bandwidth update for (.+) to 0 Mbps could not be confirmed \(([\s\S]+)\)$/, "Не удалось подтвердить снятие индивидуального лимита пользователя «$1»: $2"],
      [/^bandwidth update for (.+) to (\d+) Mbps could not be confirmed \(([\s\S]+)\)$/, "Не удалось подтвердить установку лимита скорости пользователя «$1» на $2 Мбит/с: $3"],
      [/^bandwidth for (.+) set to (\d+) Mbps on live session\(s\); users file update could not be confirmed \((.+)\)$/, "Для текущих сессий пользователя «$1» установлен лимит $2 Мбит/с. Не удалось подтвердить обновление файла пользователей: $3"],
      [/^restored (\d+) file\(s\) into \/etc\/qeli \(pre-restore backup saved to (.+?)\)\. Removed (\d+) item\(s\) not present in the archive\. EXACT restore — files absent from the archive were removed except local operational state and routing hook dependencies\. Restart the server to apply\.$/, "Файлы восстановлены в /etc/qeli ($1). Копия перед восстановлением сохранена в $2. Удалено элементов, отсутствующих в архиве: $3. Служебные файлы и зависимости хуков маршрутизации сохранены. Перезапустите сервер для применения изменений."],
      [/^restored (\d+) file\(s\) into \/etc\/qeli \(pre-restore backup saved to (.+?)\)\. OVERLAY restore — files in the archive replaced their live copies\. Files absent from the archive were kept\. User records are not merged\. Restart the server to apply\.$/, "Файлы восстановлены в /etc/qeli ($1). Копия перед восстановлением сохранена в $2. Файлы из архива заменили текущие, остальные сохранены. Записи пользователей не объединяются. Перезапустите сервер для применения изменений."],
      [/^`systemctl restart (.+)` exited with (.+) — the server is still running the OLD configuration\. Restart it manually\.$/, "Команда `systemctl restart $1` завершилась со статусом $2. Сервер работает с прежней конфигурацией. Перезапустите его вручную."],
      [/^could not confirm `systemctl restart (.+)` \((.+)\)\. The request may already be queued in systemd; check the service status and journal before retrying\.$/, "Не удалось подтвердить перезапуск $1 ($2). Запрос уже может быть в очереди systemd. Проверьте состояние службы и журнал перед повторной попыткой."],
      [/^source IP locked for (\d+)s after too many failed attempts$/, 'IP-адрес заблокирован на $1 с из-за слишком большого числа неудачных попыток.'],
      [/^The browser cookie was cleared, but existing session tokens could not be revoked: (.+)\. Change the admin password before treating logout as complete\.$/, 'Cookie удалена из браузера. Ошибка отзыва действующих сессий: $1. Смените пароль администратора, чтобы завершить все сессии.'],
      [/^Host CPU at (\d+)% — sustained load can throttle throughput\.$/, "Загрузка CPU — $1%. Длительная нагрузка может снизить пропускную способность."],
      [/^Host memory at (\d+)% — risk of OOM-kill\.$/, "Оперативная память занята на $1%. При её нехватке ОС может завершить процессы."],
      [/^Disk (\d+)% full — log \/ identity writes may start failing\.$/, "Диск заполнен на $1%. Запись журналов и ключей идентификации может завершаться ошибкой."],
      [/^Could not verify iptables availability: (.+)\. Check the host's firewall tools and retry diagnostics\.$/, "Не удалось проверить доступность iptables: $1. Проверьте средства настройки брандмауэра и повторите диагностику."],
      [/^connecting '(.+)'$/, "Подключается профиль «$1»"],
      [/^disconnected '(.+)'$/, "Профиль «$1» отключён"],
      [/^profile deleted, but auxiliary cleanup failed: (.+)$/, "Профиль удалён. Не удалось убрать вспомогательные файлы: $1"],
      [/^could not stop profile '(.+)': (.+)$/, "Не удалось остановить профиль «$1»: $2"],
      [/^could not delete (.+): (.+)$/, "Не удалось удалить $1: $2"],
      [/^cannot read current server config '(.+)': (.+)$/, "Не удалось прочитать текущую конфигурацию сервера «$1»: $2"],
      [/^cannot parse current server config '(.+)': (.+)$/, "Не удалось разобрать текущую конфигурацию сервера «$1»: $2"],
      [/^current server config '(.+)' has (\d+) unreadable or ambiguous value\(s\): (.+)$/, "В текущей конфигурации сервера «$1» есть нераспознанные или неоднозначные значения ($2): $3"],
      [/^profile '(.+)' identity_key: (.+)$/, "Ключ идентификации профиля «$1», identity_key: $2"],
      [/^profile '(.+)': post_up\/post_down can only be set by editing the config file directly, not via the panel$/, "Для профиля «$1» параметры post_up/post_down задаются в файле конфигурации на сервере."],
      [/^profile '(.+)' not found$/, "Профиль «$1» не найден"],
      [/^rotated identity for '(.+)' — restart to apply, then update auth\.server_public_key on its clients$/, "Ключ идентификации профиля «$1» перевыпущен. Перезапустите сервер, затем обновите auth.server_public_key у подключающихся к нему клиентов."],
      [/^profile '(.+)' is not loaded \(currently loaded: (.+)\)\.$/, "Профиль «$1» не загружен. Сейчас загружены: $2."],
      [/^user '(.+)' not found$/, "Пользователь «$1» не найден"],
      [/^user '(.+)' was deleted concurrently; password was not reset$/, "Пользователь «$1» удалён другим запросом. Пароль не сброшен."],
      [/^user '(.+)' was deleted concurrently — change NOT applied$/, "Пользователь «$1» удалён другим запросом. Изменение не применено."],
      [/^user '(.+)' already exists(?: \(created concurrently\))?$/, "Пользователь «$1» уже существует"],
      [/^user '(.+)' created$/, "Пользователь «$1» создан"],
      [/^user '(.+)' updated$/, "Данные пользователя «$1» обновлены"],
      [/^user '(.+)' deleted$/, "Пользователь «$1» удалён"],
      [/^user '(.+)' enabled$/, "Пользователь «$1» включён"],
      [/^user '(.+)' disabled$/, "Пользователь «$1» отключён"],
      [/^group '(.+)' saved$/, "Группа «$1» сохранена"],
      [/^group '(.+)' deleted$/, "Группа «$1» удалена"],
      [/^group '(.+)' not found$/, "Группа «$1» не найдена"],
      [/^bandwidth for '(.+)' set to (.+) Mbps \(burst (.+)\)$/, "Лимит скорости «$1» установлен на $2 Мбит/с (burst $3)"],
      [/^static_ipv6 (.+) is already assigned to user '(.+)' — two users cannot share one address$/, "Статический IPv6-адрес $1 уже назначен пользователю «$2». Выберите другой адрес."],
      [/^(\d+) problem\(s\) whose defaults would be substituted silently: (.+)$/, "Некорректные параметры, для которых пришлось бы подставить значения по умолчанию ($1): $2"],
      [/^snapshot has (\d+) invalid setting\(s\): (.+)$/, "В снимке есть некорректные параметры ($1): $2"],
      [/^inspect config snapshot (.+): (.+)$/, "Не удалось проверить снимок конфигурации $1: $2"],
      [/^Restart did NOT take effect: ([\s\S]+)$/, detailNotice("Перезапуск не выполнен")],
      [/^Restart outcome is unconfirmed: ([\s\S]+)$/, detailNotice("Результат перезапуска пока не подтверждён")],
      [/^Invalid (Telegram|Webhook) log filters: ([\\s\\S]+)$/, "Некорректные правила журнала для $1: $2"],
      [/^Invalid log filter list: (.+)$/, "Некорректный список правил журнала: $1"],
      [/^Could not load config: ([\s\S]+)$/, detailNotice("Не удалось загрузить конфигурацию")],
      [/^Logout failed: ([\s\S]+)$/, detailNotice("Не удалось выйти из панели")],
      [/^Client log unavailable: ([\s\S]+)$/, detailNotice("Журнал клиента недоступен")],
      [/^cannot create client profile directory: ([\s\S]+)$/, detailNotice("Не удалось создать каталог клиентских профилей")],
      [/^invalid qeli:\/\/ link: ([\s\S]+)$/, detailNotice("Некорректная ссылка qeli://")],
      [/^Quick Start config would be rejected at startup: ([\s\S]+)$/, detailNotice("Сервер отклонит настройки быстрого старта при запуске")],
      [/^current config is invalid: ([\s\S]+)$/, detailNotice("Текущая конфигурация некорректна")],
      [/^Quick Start generated an unreadable config: ([\s\S]+)$/, detailNotice("Быстрый старт создал конфигурацию в неверном формате")],
      [/^Quick Start conflicts with existing static user addresses: ([\s\S]+)$/, detailNotice("Настройки быстрого старта конфликтуют со статическими адресами пользователей")],
      [/^Quick Start conflicts with host networking: ([\s\S]+)$/, detailNotice("Настройки быстрого старта конфликтуют с сетью хоста")],
      [/^refusing Quick Start without a rollback snapshot: ([\s\S]+)$/, detailNotice("Быстрый старт остановлен. Нужен снимок для отката")],
      [/^Quick Start write failed: ([\s\S]+)$/, detailNotice("Не удалось сохранить настройки быстрого старта")],
      [/^invalid config: ([\s\S]+)$/, detailNotice("Некорректная конфигурация")],
      [/^config path rejected: ([\s\S]+)$/, detailNotice("Путь к конфигурации отклонён")],
      [/^refusing to write a config that fails re\-parse: ([\s\S]+)$/, detailNotice("Сохранение отменено. Повторная проверка конфигурации завершилась ошибкой")],
      [/^refusing to write a config the server would reject at startup: ([\s\S]+)$/, detailNotice("Сохранение отменено. Сервер отклонит эту конфигурацию при запуске")],
      [/^refusing to write profile reservations that conflict with existing users: ([\s\S]+)$/, detailNotice("Сохранение отменено. Резервирования профиля конфликтуют с настройками пользователей")],
      [/^refusing to save a config that conflicts with host networking: ([\s\S]+)$/, detailNotice("Сохранение отменено. Конфигурация конфликтует с сетью хоста")],
      [/^refusing to write a config that conflicts with host networking: ([\s\S]+)$/, detailNotice("Сохранение отменено. Конфигурация конфликтует с сетью хоста")],
      [/^refusing raw config with profile reservations that conflict with existing users: ([\s\S]+)$/, detailNotice("Сохранение отменено. Резервирования в INI конфликтуют с настройками пользователей")],
      [/^profile '([^']+)': IP address (\S+) is held by DHCP$/, "Профиль «$1». DHCP уже удерживает адрес $2."],
      [/^profile '([^']+)': IP address (\S+) is in use by another VPN session$/, "Профиль «$1». Адрес $2 занят другой VPN-сессией."],
      [/^profile '([^']+)': IP address (\S+) is reserved for another user$/, "Профиль «$1». Адрес $2 зарезервирован для другого пользователя."],
      [/^refusing to save without a rollback snapshot: ([\s\S]+)$/, detailNotice("Сохранение отменено. Нужен снимок для отката")],
      [/^write error: ([\s\S]+)$/, detailNotice("Ошибка записи")],
      [/^read error: ([\s\S]+)$/, detailNotice("Ошибка чтения")],
      [/^inspect config history: ([\s\S]+)$/, detailNotice("Не удалось прочитать историю конфигурации")],
      [/^snapshot is no longer parseable: ([\s\S]+)$/, detailNotice("Не удалось разобрать снимок конфигурации")],
      [/^snapshot would be rejected at startup: ([\s\S]+)$/, detailNotice("Сервер отклонит снимок при запуске")],
      [/^snapshot conflicts with existing static user addresses: ([\s\S]+)$/, detailNotice("Снимок конфликтует со статическими адресами пользователей")],
      [/^snapshot conflicts with current host networking: ([\s\S]+)$/, detailNotice("Снимок конфликтует с текущей сетью хоста")],
      [/^refusing rollback without preserving the current config: ([\s\S]+)$/, detailNotice("Откат отменён. Не удалось сохранить текущую конфигурацию")],
      [/^rollback write failed: ([\s\S]+)$/, detailNotice("Не удалось записать конфигурацию при откате")],
      [/^restart refused: ([\s\S]+)$/, detailNotice("Перезапуск отклонён")],
      [/^rotate failed: ([\s\S]+)$/, detailNotice("Не удалось перевыпустить ключ")],
      [/^identity key unavailable: ([\s\S]+)$/, detailNotice("Ключ идентификации недоступен")],
      [/^usage accounting is unavailable: ([\s\S]+)$/, detailNotice("Учёт трафика недоступен")],
      [/^static address conflicts with the active profile configuration: ([\s\S]+)$/, detailNotice("Статический адрес конфликтует с действующей конфигурацией профиля")],
      [/^restore unavailable: ([\s\S]+)$/, detailNotice("Восстановление недоступно")],
      [/^task error: ([\s\S]+)$/, detailNotice("Ошибка выполнения операции")],
      [/^Subnet overlap: (.+)$/, 'Пересечение подсетей: $1'],
      [/^Subnet overlaps the tunnel pool: (.+)$/, 'Подсеть пересекается с пулом туннеля: $1'],
      [/^Gateway is unavailable: (.+)$/, 'Шлюз недоступен: $1'],
      [/^Restrict the gateway to this profile: (.+)$/, 'Закрепите шлюз за этим профилем: $1'],
      [/^Configure IPv4 LAN subnets for gateway: (.+)$/, 'Задайте локальные подсети IPv4 для шлюза: $1'],
      [/^Existing subnet route has a different gateway: (.+)$/, 'У действующего маршрута другой шлюз: $1'],
      [/^Subnet route count exceeds the supported limit: (.+)$/, 'Превышен допустимый объём маршрутов: $1'],
      [/^Server error \((\d+)\)$/, 'Ошибка сервера ($1)'],
      [/^Network error: ([\s\S]+)$/, detailNotice('Сетевая ошибка')],
      [/^Failed to load config: ([\s\S]+)$/, detailNotice('Не удалось загрузить конфигурацию')],
      [/^(\d+) users$/, '$1 польз.'],
      [/^(\d+) lines$/, '$1 строк'],
      [/^(\d+) entries$/, '$1 записей'],
      [/^(\d+) outbound profile\(s\)$/, '$1 исходящих профилей'],
      [/^(\d+) shown · (\d+) total · (\d+|—) online$/, '$1 показано · $2 всего · $3 в сети'],
      [/^Showing (\d+)–(\d+) of (\d+) sessions$/, 'Показано $1–$2 из $3 сессий'],
      [/^Showing (\d+)–(\d+) of (\d+) users$/, 'Показано $1–$2 из $3 пользователей'],
      [/^Page (\d+) of (\d+)$/, 'Страница $1 из $2'],
      [/^(\d+) selected$/, 'Выбрано: $1'],
      [/^● Online ×(\d+)$/, '● В сети ×$1'],
      [/^(\d+) outbound packet\(s\) were dropped by server backpressure\.$/, '$1 исходящих пакетов потеряно из-за backpressure сервера.'],
      [/^The server dropped (\d+) packet\(s\) in current sessions\.$/, 'Сервер отбросил пакеты в текущих сессиях ($1).'],
      [/^The server dropped (\d+) packet\(s\) in the last 60 s\.$/, 'Сервер отбросил пакеты за последние 60 секунд ($1).'],
    ],
  };

  // English-string -> translation. 'en' is identity (no entry needed).
  const DICT = {
    ru: {
      "Download archive": "Скачать архив",
      "Host metrics": "Метрики сервера",
      "User statistics": "Статистика пользователей",
      "1 second": "1 секунда",
      "1 minute": "1 минута",
      "5 minutes": "5 минут",
      "Daily": "По дням",
      "Completed sessions": "Завершённые сессии",
      "Hours": "ч",
      "Days": "дн.",
      "Create backup": "Создать копию",
      "Download a configuration archive from this server.": "Скачать архив конфигурации сервера.",
      "Restore configuration": "Восстановление конфигурации",
      "Select a previously saved archive and review the restore options.": "Выберите сохранённый архив и способ восстановления.",
      "Historical statistics are stored separately and are not included in the archive.": "История статистики хранится отдельно и не входит в архив.",
      "Check again": "Проверить снова",
      "Full restart permission denied. Run this command on the server as an administrator:": "Нет прав на полный перезапуск. Выполните на сервере от имени администратора:",
      "Full restart permission denied. Ask the server administrator to check the service permission.": "Нет прав на полный перезапуск. Проверьте права службы на сервере.",
      "Full restart unavailable: systemctl is missing. Restart Qeli using your service manager.": "Полный перезапуск недоступен: отсутствует systemctl. Перезапустите Qeli через менеджер служб.",
      "Could not verify full restart permission.": "Не удалось проверить права на полный перезапуск.",
      "pkcheck not found": "Нет pkcheck",
      "Full restart check: pkcheck is missing. Install the Polkit package for your Linux distribution, then check again.": "Проверка перезапуска: утилита pkcheck отсутствует. Установите пакет Polkit для вашего дистрибутива Linux и повторите проверку.",
      "Process information unreadable": "Нет доступа к данным процесса",
      "Full restart check: Qeli cannot read /proc/self/stat. Ask the administrator to check procfs access for the service, then check again.": "Проверка перезапуска: Qeli не может прочитать /proc/self/stat. Проверьте с администратором доступ службы к procfs и повторите проверку.",
      "Invalid process information": "Некорректные данные процесса",
      "Full restart check: the process start time could not be read from /proc/self/stat. Check the procfs environment and Qeli version, then check again.": "Проверка перезапуска: не удалось определить время запуска процесса из /proc/self/stat. Проверьте окружение procfs и версию Qeli, затем повторите проверку.",
      "Polkit check timed out": "Таймаут Polkit",
      "Full restart check: pkcheck did not answer within 3 seconds. Check Polkit and the system D-Bus service, then check again.": "Проверка перезапуска: pkcheck не ответил за 3 секунды. Проверьте работу Polkit и системной службы D-Bus, затем повторите проверку.",
      "pkcheck access error": "Ошибка доступа к pkcheck",
      "Full restart check: pkcheck could not be accessed. Ask the administrator to check the package permissions and service restrictions, then check again.": "Проверка перезапуска: не удалось получить доступ к pkcheck. Проверьте с администратором права пакета и ограничения службы, затем повторите проверку.",
      "pkcheck could not start": "Не запускается pkcheck",
      "Full restart check: pkcheck or its runtime is unavailable. Check the installed Polkit package and its dependencies, then check again.": "Проверка перезапуска: pkcheck или его окружение недоступны. Проверьте установленный пакет Polkit и его зависимости, затем повторите проверку.",
      "Invalid check output": "Некорректный вывод проверки",
      "Full restart check: pkcheck returned invalid or excessive output. Check the Polkit package and journal, then check again.": "Проверка перезапуска: pkcheck вернул некорректный или слишком большой вывод. Проверьте пакет и журнал Polkit, затем повторите проверку.",
      "pkcheck I/O error": "Ошибка ввода-вывода pkcheck",
      "Full restart check: an I/O error prevented the authorization probe from completing. Check the Qeli and Polkit journals, then check again.": "Проверка перезапуска: ошибка ввода-вывода помешала завершить проверку прав. Проверьте журналы Qeli и Polkit, затем повторите проверку.",
      "pkcheck interrupted": "Проверка pkcheck прервана",
      "Full restart check: pkcheck was terminated before producing a result. Check service restrictions and the Polkit journal, then check again.": "Проверка перезапуска: процесс pkcheck был завершён до получения результата. Проверьте ограничения службы и журнал Polkit, затем повторите проверку.",
      "Polkit unavailable": "Polkit недоступен",
      "Full restart check: the Polkit D-Bus service is unavailable. Ask the administrator to check the Polkit package and service, then check again.": "Проверка перезапуска: служба Polkit недоступна через D-Bus. Проверьте с администратором наличие пакета и состояние службы Polkit, затем повторите проверку.",
      "D-Bus unavailable": "D-Bus недоступен",
      "Full restart check: pkcheck could not connect to the system D-Bus. Ask the administrator to check D-Bus access and service status, then check again.": "Проверка перезапуска: pkcheck не смог подключиться к системной шине D-Bus. Проверьте с администратором доступ к D-Bus и состояние службы, затем повторите проверку.",
      "pkcheck failed": "Ошибка pkcheck",
      "Full restart check: pkcheck returned an unexpected exit code. Check the Polkit service and journal, then check again.": "Проверка перезапуска: pkcheck вернул неожиданный код завершения. Проверьте службу и журнал Polkit, затем повторите проверку.",
      "Check details unavailable": "Нет подробностей проверки",
      "Full restart check: the server did not report the cause. Check the server version and Polkit journal, then check again.": "Проверка перезапуска: сервер не сообщил причину. Проверьте версию сервера и журнал Polkit, затем повторите проверку.",
      "pkcheck exit code: {}": "Код завершения pkcheck: {}",
      "This check does not establish whether restart is permitted.": "Права на перезапуск пока не подтверждены и не опровергнуты.",
      "Could not read restart diagnostics. Check the server connection and try again.": "Не удалось получить результат диагностики перезапуска. Проверьте связь с сервером и повторите проверку.",
      "Full restart must be performed from the container host.": "Полный перезапуск выполняется на хосте контейнера.",
      "Full restart must be performed the same way Qeli was started.": "Полный перезапуск выполняется тем же способом, которым запущен Qeli.",
      "Statistics": "Статистика",
      "Accounts": "Учётные записи",
      "Traffic history": "История трафика",
      "Calendar month": "Календарный месяц",
      "General statistics": "Общая статистика",
      "Statistics for {} selected users": "Статистика выбранных пользователей: {}",
      "Custom dates": "Произвольные даты",
      "From date (UTC)": "С даты (UTC)",
      "To date (UTC)": "По дату (UTC)",
      "Show report": "Показать отчёт",
      "Users in report": "Пользователи отчёта",
      "Add user to report": "Добавить в отчёт",
      "Remove {} from report": "Исключить {} из отчёта",
      "Choose a valid date range of up to 730 days.": "Выберите корректный диапазон до 730 дней.",
      "Chart grouping": "Группировка графика",
      "Automatic grouping": "Автоматически",
      "Chart traffic": "Трафик на графике",
      "Chart range": "Диапазон графика",
      "Recorded intervals": "Накопленные данные",
      "Entire period": "Весь период",
      "The long chart is aggregated automatically. The report retains the selected grouping.": "Длинный график автоматически агрегирован. В отчёте сохраняется выбранная детализация.",
      "Traffic report": "Отчёт по трафику",
      "Download report": "Скачать отчёт",
      "Report view": "Вид отчёта",
      "By user": "По пользователям",
      "By period": "По периодам",
      "Users by period": "Пользователи по периодам",
      "Report grouping": "Группировка отчёта",
      "Newest period first": "Сначала новые периоды",
      "Oldest period first": "Сначала старые периоды",
      "No recorded data for this report.": "Нет записанных данных для отчёта.",
      "Period": "Период",
      "Data coverage and accuracy": "Полнота и точность данных",
      "Showing {}–{} of {} records": "Показано {}–{} из {} записей",
      "Records: {}": "Записей: {}",
      "User statistics export unavailable": "Не удалось выгрузить статистику",
      "Report downloaded: {} records": "Отчёт скачан: {} записей",
      "Report is too large. Narrow the date range or select fewer users.": "Отчёт слишком большой. Сократите период или выберите меньше пользователей.",
      "Users with recorded data": "Пользователи с данными",
      "Recorded completed sessions": "Записано завершённых сессий",
      "Session duration": "Длительность сессий",
      "Traffic by period": "Трафик за период",
      "Filter recorded activity": "Фильтр по активности",
      "Recorded activity": "Есть данные",
      "All users": "Все пользователи",
      "Least traffic": "Меньше всего трафика",
      "Longest session duration": "Наибольшая длительность сессий",
      "Shortest session duration": "Наименьшая длительность сессий",
      "Most sent to clients": "Больше отправлено клиентам",
      "Most received from clients": "Больше принято от клиентов",
      "No matching users.": "Нет подходящих пользователей.",
      "Statistics for {}": "Статистика {}",
      "Only current accounts are included. Session duration is the sum of recorded sessions ending in the period, not unique online time.": "Учитываются только существующие учётные записи. Длительность — сумма времени записанных сессий, завершившихся в периоде, а не уникальное время в сети.",
      "Statistics storage is unavailable or recording is interrupted. Previously recorded history remains available.": "Хранилище недоступно или запись прервана. Ранее записанная история остаётся доступной.",
      "Session recording is not confirmed or sessions were missed. History may be incomplete.": "Запись сессий не подтверждена или некоторые сессии пропущены. История может быть неполной.",
      "Observed traffic only. Missing intervals are not zero traffic. Accounting and quotas are unchanged.": "Только наблюдаемый трафик. Отсутствие данных не означает нулевой трафик. Учёт и квоты не меняются.",
      "Observed traffic: {} – {}": "Наблюдаемый трафик: {} – {}",
      "Users: {} of {}": "Пользователей: {} из {}",
      "Showing {}–{} of {} users": "Показано {}–{} из {} пользователей",
      "Page {} of {}": "Страница {} из {}",
      "Hourly": "По часам",
      "Weekly": "По неделям",
      "Monthly": "По месяцам",
      "Invalid statistics period": "Недопустимый период статистики",
      "User statistics unavailable or invalid filters": "Статистика недоступна или недопустимые фильтры",
      "Current users unavailable": "Не удалось получить список пользователей",
      "Storage limit": "Лимит хранилища",
      "Maximum database size": "Максимальный размер базы",
      "Maximum database size (MiB)": "Максимальный размер базы (МиБ)",
      "MiB": "МиБ",
      "Database: {} / {} MiB · WAL: {} MiB": "База: {} / {} МиБ · WAL: {} МиБ",
      "16–4096 MiB; leave blank to use the server default. The WAL is separate. When the database fills, the oldest statistics are removed to make room. Available history may be shorter than the retention periods.": "16–4096 МиБ; пустое поле — лимит сервера по умолчанию. WAL хранится отдельно. При заполнении базы удаляются самые старые записи статистики. Доступная история может быть короче заданных сроков.",
      "Old history has been removed because the storage limit was reached.": "Старые записи истории удалены из-за достижения лимита хранилища.",
      "Showing the last successful result.": "Показаны данные последнего успешного запроса.",
      "Backups": "Резервные копии",
      "Interface": "Интерфейс",
      "Store historical statistics": "Хранить историю статистики",
      "Off by default. When enabled, history is saved to SQLite. The live chart, traffic accounting and quotas are independent.": "По умолчанию выключено. При включении история сохраняется в SQLite. Текущий график, учёт трафика и квоты работают независимо.",
      "Disabling recording keeps existing history. New data is not backfilled.": "Отключение записи сохраняет накопленную историю. Пропущенные данные не восстанавливаются.",
      "Retention periods": "Сроки хранения",
      "Host metrics, 1 second (hours)": "Метрики хоста, 1 секунда (часы)",
      "Host metrics, 1 minute (days)": "Метрики хоста, 1 минута (дни)",
      "Host metrics, 5 minutes (days)": "Метрики хоста, 5 минут (дни)",
      "User traffic, 5 minutes (days)": "Трафик пользователей, 5 минут (дни)",
      "User traffic, daily (days)": "Трафик пользователей, по дням (дни)",
      "Completed sessions (days)": "Завершённые сессии (дни)",
      "Expired history is removed while recording is enabled. Accounted traffic and limits are unaffected.": "Просроченная история удаляется при включённой записи. Учёт трафика и лимиты не затрагиваются.",
      "Statistics settings saved": "Настройки статистики сохранены",
      "Configuration backup": "Резервные копии конфигурации",
      "Download or restore a server configuration backup. Historical statistics are stored separately and are not included.": "Скачать или восстановить резервную копию конфигурации сервера. История статистики хранится отдельно и в копию не входит.",
      "Dashboard preferences": "Настройки дашборда",
      "Default history period": "Период истории по умолчанию",
      "Saved in this browser. Longer periods require recorded history on the server.": "Сохраняется в этом браузере. Для длительных периодов нужна записанная история на сервере.",
      "History period": "Период истории",
      "Graph values": "Значения графика",
      "Average": "Среднее",
      "Interval: {}": "Интервал: {}",
      "Inspect graph points with the arrow keys": "Просмотр точек графика клавишами со стрелками",
      "5 min": "5 мин",
      "15 min": "15 мин",
      "1 hour": "1 час",
      "6 hours": "6 ч",
      "24 hours": "24 ч",
      "No stored history for this period": "Нет сохранённой истории за этот период",
      "Statistics settings unavailable on this server": "На этом сервере настройки статистики недоступны",
      "Statistics settings unavailable": "Настройки статистики недоступны",
      "Statistics storage unavailable": "Хранилище статистики недоступно",
      "Could not save statistics settings": "Не удалось сохранить настройки статистики",
      "Statistics history unavailable": "История статистики недоступна",
      "Preview is read-only. Use an isolated test server to enable manual writes.": "Предпросмотр доступен только для чтения. Для ручных изменений используйте отдельный тестовый сервер.",
      "Traffic and load": "Трафик и нагрузка",
      "Graph view": "Вид графика",
      "Resource graph": "График ресурсов",
      "Resources": "Ресурсы",
      "Disk": "Диск",
      "Memory": "Память",
      "Host CPU": "CPU хоста",
      "Qeli process memory": "Память процесса Qeli",
      "Peak": "Пик",
      "History: {}": "История: {}",
      "Ready listeners / enabled profiles": "Готовые слушатели / включённые профили",
      "Losses (60 s)": "Потери за 60 с",
      "Incoming": "Входящие",
      "Outgoing": "Исходящие",
      "Connection view": "Вид подключений",
      "Connections overview": "Подключения",
      "Traffic of all active sessions": "Трафик всех активных сессий",
      "Sort by combined sent and received traffic": "Сортировать по суммарному отправленному и принятому трафику",
      "Sessions: {}": "Сессий: {}",
      "Matching sessions: {}": "Найдено сессий: {}",
      "Pairs: {}": "Пар: {}",
      "Peer A": "Пир A",
      "Peer B": "Пир B",
      "Path": "Путь",
      "Both directions": "Оба направления",
      "A → B": "A → B",
      "B → A": "B → A",
      "Transport status": "Состояние транспорта",
      "Listener": "Слушатель",
      "No profiles": "Нет профилей",
      "No matching client profiles": "Нет подходящих клиентских профилей",
      "No eligible direct peer profiles": "Нет профилей с прямой связью",
      "Automatic profile selection": "Автовыбор профиля",
      "Total direct pairs across profiles": "Всего прямых пар во всех профилях",
      "No direct peer records in the selected profile": "В выбранном профиле нет записей о прямых парах",
      "First direction": "Первое направление",
      "Second direction": "Второе направление",
      "Server diagnostics": "Диагностика сервера",
      "Total traffic": "Общий трафик",
      "↑ Total sent": "↑ Отправлено всего",
      "↓ Total received": "↓ Принято всего",
      "Outgoing connections": "Исходящие подключения",
      "Backup": "Резервная копия",
      "Roaming: failed / grace expired": "Роуминг: ошибки / истёк период",
      "Roaming failures": "Сбои роуминга",
      "Failed session transfers and expired TCP roaming grace periods": "Неудачные переносы сессии и истечение периода ожидания TCP-роуминга",
      "Roaming: pending paths": "Роуминг: ожидающие пути",
      "Service and host": "Служба и хост",
      "PID": "PID",
      "No active warnings": "Нет активных предупреждений",
      "Status unavailable": "Статус недоступен",
      "Recent administrative actions": "Последние действия",
      "Administrative actions →": "Журнал действий →",
      "Runtime unavailable": "Данные выполнения недоступны",
      "Speed limit: {} Mbps": "Ограничение скорости: {} Мбит/с",
      "Transport health unavailable": "Состояние транспорта недоступно",
      "Usage accounting is unavailable": "Учёт трафика недоступен",
      "Showing {}–{} of {} pairs": "Показано {}–{} из {} пар",
      "Invited": "Приглашение",
      "Awaiting acknowledgment": "Ожидание подтверждения",
      "Authorized": "Авторизована",
      "Pending paths": "Ожидающие пути",
      "Failed / grace expired": "Ошибки / истёк период",
      "Actions ⋯": "Действия ⋯",
      "↓ To clients": "↓ К клиентам",
      "↑ From clients": "↑ От клиентов",
      "↻": "↻",
      "Autostart": "Автозапуск",
      "Current": "Текущая скорость",
      "Accounted totals can change when per-user counters are reset.": "Учтённые итоги могут измениться при сбросе счётчиков пользователей.",
      "Counters reset when the data-plane worker restarts.": "Счётчики сбрасываются при перезапуске обработчика данных.",
      "Saved and running settings could not be compared. Reload to check pending changes.": "Не удалось сравнить сохранённые и действующие настройки. Обновите данные для проверки ожидающих изменений.",
      "Unverified": "Не проверен",
      "Profile settings are unavailable. The effective reservation is unknown.": "Настройки профилей недоступны. Действующий резерв адреса неизвестен.",
      "Profile saved. Restart failed:": "Профиль сохранён. Перезапуск отклонён:",
      "Profile saved; restart unconfirmed": "Профиль сохранён; перезапуск не подтверждён",
      "{} profile saved; restart refused": "Профиль {} сохранён; перезапуск отклонён",
      "Restart request timed out before it could be sent.": "Время ожидания истекло до отправки команды перезапуска.",
      "Saved settings are shown; the running settings are unavailable.": "Показаны сохранённые настройки; действующие настройки недоступны.",
      "Saved profile settings differ from the running worker. Restart to apply them.": "Сохранённые настройки профиля отличаются от действующих. Для применения нужен перезапуск.",
      "Running profile settings are unavailable. Saved settings are shown.": "Действующие настройки профиля недоступны. Показаны сохранённые настройки.",
      "Pending restart": "Ожидает перезапуска",


      // Status, banner and action messages.
      "Quick Start saved the INI, but panel settings were not applied live; inspect the current INI and server logs before restarting.": "Быстрый старт сохранил файл INI. Настройки панели пока не применились. Проверьте конфигурацию и журнал сервера перед перезапуском.",
      "Existing profile enabled; credentials preserved and requested IP mode applied.": "Существующий профиль включён, режим IP применён. Данные для входа сохранены.",
      "config saved, but panel settings were not applied live; the previous panel authentication remains active. Inspect the current INI and server logs before retrying or restarting.": "Конфигурация сохранена. Пока действуют прежние настройки входа в панель. Проверьте файл INI и журнал сервера перед повторной попыткой или перезапуском.",
      "config saved. A startup-only setting changed (panel listener, session-key source, auth.users_file, server.firewall or logging settings) — apply it with a FULL restart using the panel restart action or `systemctl restart qeli`.": "Конфигурация сохранена. Для применения параметров запуска перезапустите сервер из панели или командой `systemctl restart qeli`.",
      "raw config saved (comments preserved), but panel settings were not applied live; the previous panel authentication remains active. Inspect the current INI and server logs before retrying or restarting.": "Файл INI и комментарии сохранены. Пока действуют прежние настройки входа в панель. Проверьте конфигурацию и журнал сервера перед повторной попыткой или перезапуском.",
      "raw config saved (comments preserved). A startup-only setting changed (panel listener, session-key source, auth.users_file, server.firewall or logging settings); apply it with a FULL restart using the panel restart action or `systemctl restart qeli`.": "Файл INI и комментарии сохранены. Для применения параметров запуска перезапустите сервер из панели или командой `systemctl restart qeli`.",
      "Configuration snapshot restored, but panel settings were not applied live; inspect the current INI and server logs before restarting.": "Снимок конфигурации восстановлен. Настройки панели пока не применились. Проверьте файл INI и журнал сервера перед перезапуском.",
      "Cannot read the current server configuration": "Не удалось прочитать текущую конфигурацию сервера",
      "cannot read the current server configuration": "Не удалось прочитать текущую конфигурацию сервера",
      "notification service is unavailable": "Служба уведомлений недоступна",
      "brute-force settings saved; panel reload failed and VPN policy awaits worker restart": "Настройки защиты от перебора сохранены. Панель не смогла применить изменения. Настройки VPN вступят в силу после перезапуска обработчика.",
      "brute-force settings saved; panel reload failed, check the INI and logs before restart": "Настройки защиты от перебора сохранены. Панель не смогла применить изменения. Проверьте конфигурацию INI и журнал перед перезапуском.",
      "brute-force settings saved; VPN policy applies on next worker start": "Настройки защиты от перебора сохранены. Настройки VPN вступят в силу при следующем запуске обработчика.",
      "brute-force settings saved; VPN worker reload requested": "Настройки защиты от перебора сохранены. Запрошено обновление настроек обработчика VPN.",
      "brute-force settings saved and applied live": "Настройки защиты от перебора сохранены и применены.",
      "mbps is required; use 0 to remove the override": "Укажите mbps. Значение 0 снимает ограничение скорости сессии.",
      "profile must be a string": "Поле profile должно содержать строку",
      "Not running under systemd — the panel cannot restart the process itself. Profile / data-plane changes apply with the worker restart; for startup-only settings restart the qeli process the way you started it.": "Панель запущена вне systemd. Изменения настроек профилей применяются при перезапуске обработчика. Чтобы применить параметры запуска, перезапустите Qeli тем же способом, которым его запустили.",
      "This server runs inside a container — systemctl is not available here, so \"Apply & Restart\" cannot restart the process. Profile / data-plane changes apply with the in-process worker restart. To change startup-only settings (panel listener, session-key source, auth.users_file or logging settings), recreate the container (e.g. `docker restart <name>`) after saving.": "Сервер работает в контейнере. Для применения настроек профилей перезапустите обработчик. Чтобы применить адрес панели, источник ключа сессий, auth.users_file или настройки журнала, сохраните изменения и перезапустите контейнер, например командой `docker restart <name>`.",
      "Data-plane worker is not responding — VPN profiles may be down. Check: journalctl -u qeli -e": "Обработчик трафика не отвечает. Профили VPN могут быть недоступны. Проверьте журнал командой journalctl -u qeli -e",
      "This client profile already exists. Open it for editing to load its revision.": "Клиентский профиль уже существует. Откройте его для редактирования, чтобы загрузить текущую ревизию.",
      "The client profile changed or was deleted. Reload and review it before saving.": "Клиентский профиль изменён или удалён. Обновите список и проверьте профиль перед сохранением.",
      "The client profile changed during disconnect. Nothing was deleted; reload it.": "Клиентский профиль изменился при отключении. Обновите список и проверьте профиль перед удалением.",
      "Client log not found": "Журнал клиента не найден",
      "invalid name": "Недопустимое имя",
      "a valid profile name is required": "Укажите допустимое имя профиля",
      "profile not found": "Профиль не найден",
      "Profile worker is unavailable": "Обработчик профиля недоступен",
      "INI preview unavailable": "Предпросмотр INI недоступен",
      "A configuration revision is required for this write. Reload the current configuration before saving.": "Для сохранения нужна ревизия конфигурации. Загрузите текущую конфигурацию повторно.",
      "config field required": "Укажите поле config",
      "raw field required": "Укажите поле raw",
      "invalid config history id": "Недопустимый идентификатор снимка конфигурации",
      "A startup-only setting changed (panel listener, session-key source, auth.users_file or logging settings); a worker restart cannot apply it. Restart the full qeli process.": "Изменена настройка, которая читается при запуске Qeli. Чтобы применить изменения, перезапустите весь процесс Qeli. Это касается адреса панели, источника ключа сессий, auth.users_file и настроек журнала.",
      "full restart requested — the panel will reconnect in a few seconds": "Запрошен полный перезапуск. Панель переподключится через несколько секунд.",
      "log filter exceeds 1024 bytes": "Строка поиска в журнале превышает 1024 байта",
      "user query param required": "Укажите параметр запроса user",
      "User not found": "Пользователь не найден",
      "username required": "Укажите имя пользователя",
      "group name required": "Укажите имя группы",
      "A valid Qeli API token is required": "Требуется действующий токен API Qeli",
      "Use HTTPS or a loopback SSH tunnel for the Qeli API": "Для API Qeli используйте HTTPS или локальный SSH-туннель",
      "API token verification is busy": "Проверка токена API занята. Повторите запрос.",
      "Failed to load config": "Не удалось загрузить конфигурацию",
      "Load failed": "Не удалось загрузить данные",
      "Rotate failed": "Не удалось перевыпустить ключ",
      "Identity rotated": "Ключ идентификации перевыпущен",
      "Hash failed": "Не удалось вычислить хеш",
      "Saved — restart server to apply": "Настройки сохранены. Перезапустите сервер, чтобы применить изменения.",
      "restored": "Восстановлено",
      "restore failed": "Не удалось восстановить данные",
      "Session revocation failed": "Не удалось завершить сеанс панели",
      "restart rejected": "Запрос на перезапуск отклонён",
      "cannot read config": "Не удалось прочитать конфигурацию",
      "Quick Start preview unavailable": "Предпросмотр быстрого старта недоступен",
      "profile build failed": "Не удалось подготовить профиль",
      "Failed": "Операция завершилась ошибкой",
      "Public host is required": "Укажите публичный адрес сервера",
      "Failed to generate link": "Не удалось создать ссылку",
      "Username is required": "Укажите имя пользователя",
      "Password is required": "Укажите пароль",
      "User created": "Пользователь создан",
      "Failed to create user": "Не удалось создать пользователя",
      "Failed to save": "Не удалось сохранить",
      "User enabled": "Пользователь включён",
      "User disabled": "Пользователь отключён",
      "Action failed": "Не удалось выполнить действие",
      "User deleted": "Пользователь удалён",
      "Delete failed": "Не удалось удалить",
      "Group name is required": "Укажите имя группы",
      "Group saved": "Группа сохранена",
      "Failed to save group": "Не удалось сохранить группу",
      "Group deleted": "Группа удалена",
      "{}: {} completed, {} failed": "{}: выполнено — {}, с ошибками — {}",
      "{}: {} completed, {} awaiting worker confirmation, {} failed": "{}: выполнено — {}, ждут подтверждения воркера — {}, с ошибками — {}",
      "{}: {} completed, {} awaiting worker confirmation, {} unconfirmed, {} failed": "{}: выполнено — {}, ждут подтверждения воркера — {}, результат неизвестен — {}, с ошибками — {}",
      "Imported \"{}\"": "Импортирован профиль «{}»",
      "set the bot token and chat id first": "Сначала укажите токен бота и ID чата",
      "Telegram token/chat id exceeds 512/128 bytes": "Токен Telegram или ID чата превышает лимит в 512 или 128 байт соответственно",
      "webhook URL exceeds 4096 bytes": "URL вебхука превышает 4096 байт",
      "notification payload exceeds 32 KiB": "Размер уведомления превышает 32 КиБ",
      "notification queue is full": "Очередь уведомлений переполнена",
      "notification service is stopping": "Служба уведомлений останавливается",
      "notification delivery cancelled": "Отправка уведомления отменена",
      "notification delivery timed out (including queue wait)": "Истекло время отправки уведомления с учётом ожидания в очереди",
      "cannot resolve host": "Не удалось разрешить имя хоста",
      "no usable destination address": "Нет доступного адреса получателя",
      "unterminated IPv6 host": "В IPv6-адресе отсутствует закрывающая скобка",
      "invalid IPv6 host": "Некорректный IPv6-адрес",
      "invalid authority after IPv6 host": "Некорректный порт после IPv6-адреса",
      "invalid port": "Некорректный порт",
      "timed out": "Истекло время ожидания",
      "refused: destination resolves to a private/loopback/link-local address": "Отправка отклонена. Адрес получателя относится к частной, петлевой или локальной сети.",
      "host did not resolve": "Не удалось разрешить имя хоста",
      "invalid HTTP response status": "Некорректный статус HTTP в ответе",
      "unsupported HTTP response status": "Неподдерживаемый статус HTTP в ответе",
      "URL contains whitespace or control characters": "В URL есть пробелы или управляющие символы",
      "URL must start with http:// or https://": "URL должен начинаться с http:// или https://",
      "missing host": "Укажите хост",
      "IPv6 literals must be enclosed in brackets": "IPv6-адрес нужно заключить в квадратные скобки",
      "invalid host or port": "Некорректный хост или порт",
      "Failed to fetch": "Не удалось выполнить сетевой запрос",
      "Load failed.": "Не удалось загрузить данные.",
      "NetworkError when attempting to fetch resource.": "Не удалось выполнить сетевой запрос.",
      "The operation was aborted.": "Операция прервана.",
      "The user aborted a request.": "Запрос отменён.",

      "Subnet routes": "Маршруты подсетей",
      "Preview routes": "Проверить маршруты",
      "Choose gateways assigned only to this profile. Set each gateway’s IPv4 LAN subnets in Users first.": "Выберите шлюзы, закреплённые за этим профилем. Сначала задайте их локальные подсети IPv4 в разделе «Пользователи».",
      "No eligible gateways": "Подходящих шлюзов нет",
      "Routes are up to date": "Маршруты уже настроены",
      "{} routes to add": "Маршрутов к добавлению: {}",
      "Current profile routes will be kept as explicit routes for this gateway.": "Текущие маршруты профиля сохранятся в настройках этого шлюза.",
      "Could not load gateways": "Не удалось загрузить шлюзы",
      "Could not prepare subnet routes": "Не удалось подготовить маршруты подсетей",
      "Routes saved. Reconnect the gateways to receive the new routes.": "Маршруты сохранены. Переподключите шлюзы, чтобы они получили изменения.",
      "Routes saved. Reload the worker and reconnect the gateways.": "Маршруты сохранены. Перезагрузите настройки обработчика и переподключите шлюзы.",
      "Enable client-to-client routing first": "Сначала разрешите обмен трафиком между клиентами",
      "Select at least two gateways": "Выберите хотя бы два шлюза",
      "Subnet routes changed. Preview the plan again.": "Маршруты изменились. Проверьте план ещё раз.",
      "Gateway is unavailable": "Шлюз недоступен",
      "Log contents": "Разделы журнала",
      "Server log": "Журнал сервера",
      "Saved changes": "Сохранённые изменения",
      "Journal entries": "Записи журнала",
      "Values not recorded in journal": "Значения не зафиксированы в журнале",
      "More changes: {}": "Других изменений: {}",
      "Some changes were omitted.": "Часть изменений не сохранена в журнале.",
      "0 (inherited or unlimited)": "0 (наследование или без лимита)",
      "0 (unlimited)": "0 (без лимита)",
      "Actions: {}": "Действий: {}",
      "Users: {}": "Пользователей: {}",
      "Total: {} · Online: {}": "Всего: {} · В сети: {}",
      "Showing {} of {} · Online: {}": "Показано {} из {} · В сети: {}",
      "User accounts": "Учётные записи",
      "Outbound profiles": "Исходящие профили",
      "Defaults a user inherits unless it overrides them": "Настройки, наследуемые пользователем, если нет индивидуальных значений",
      "Parameter": "Параметр",
      "Before": "До",
      "After": "После",
      "Not set": "Не задано",
      "Hidden": "Скрыто",
      "Present": "Существует",
      "Empty value": "Пустое значение",
      "Some changes were omitted to keep the journal compact.": "Часть изменений опущена для ограничения размера журнала.",
      "Change details unavailable.": "Подробности изменений недоступны.",
      "The journal keeps up to 200 recent actions. Details are available for newly recorded changes.": "Журнал хранит до 200 последних действий. Подробности доступны для новых записей.",
      "Showing {}–{} of {} actions": "Показано {}–{} из {} действий",
      "Administrative actions pages": "Страницы действий администратора",
      "Accepted": "Выполнено",
      "Create user": "Создание пользователя",
      "Enable user": "Включение пользователя",
      "Full restart": "Полный перезапуск",
      "Restore backup": "Восстановление резервной копии",
      "Administrative actions": "Действия администратора",
      "Search actions…": "Поиск действий…",
      "No matching actions": "Подходящих действий нет",
      "API token {}": "Токен API {}",
      "Panel administrator": "Администратор панели",
      "Response received": "Ответ получен",
      "Saved without worker confirmation": "Сохранено без подтверждения воркером",
      "Published, durability unconfirmed": "Файлы заменены, сохранность после сбоя не подтверждена",
      "Restore may be partially applied": "Архив мог быть применён частично",
      "Group revision unavailable. Reload before editing.": "Ревизия группы недоступна. Обновите список перед изменением.",
      "The group changed or was removed. Reload and review before retrying.": "Группа изменена или удалена. Обновите список и проверьте запись перед повтором.",
      "Reload the user before authorizing a password reset.": "Обновите запись пользователя перед подтверждением сброса пароля.",
      "Operation journal unavailable": "Журнал действий недоступен",
      "Administrative journal may be incomplete: {} write failures since panel start.": "Журнал действий может быть неполным: ошибок записи с запуска панели — {}.",
      "Preparing backup…": "Подготовка резервной копии…",
      "Restore in progress…": "Восстановление выполняется…",
      "Backup restored on disk. Restart required to apply.": "Резервная копия восстановлена на диске. Для применения нужен перезапуск.",
      "Restore result unconfirmed. Check the current files before retrying or restarting.": "Результат восстановления не подтверждён. Проверьте текущие файлы перед повтором или перезапуском.",
      "Acknowledge after checking": "Подтвердить после проверки",
      "Check and acknowledge the previous restore first.": "Сначала проверьте и подтвердите результат предыдущего восстановления.",
      "Review restore on dashboard": "Проверить восстановление на дашборде",
      "This setting belongs to the account and applies to all its profiles.": "Эта настройка относится к учётной записи и действует во всех её профилях.",
      "Effective session limit:": "Действующий лимит сессии:",
      "Individual limit (Mbps) — 0 = inherit group or unlimited": "Индивидуальный лимит (Мбит/с) — 0 = наследовать лимит группы или без ограничений",
      "Enter a whole number from 0 to 4294967295.": "Введите целое число от 0 до 4294967295.",
      "Could not load individual bandwidth limit.": "Не удалось загрузить индивидуальный лимит скорости.",
      "Reload settings before saving again.": "Обновите настройки перед повторным сохранением.",
      "Could not download backup.": "Не удалось скачать резервную копию.",
      "Unexpected backup download response.": "Неожиданный ответ при скачивании резервной копии.",
      "Backup downloaded with warnings. Some optional files may be missing; inspect the server log.": "Резервная копия скачана с предупреждениями. Некоторые необязательные файлы могут отсутствовать; проверьте журнал сервера.",
      "Backup download started.": "Скачивание резервной копии начато.",
      "Backup archive exceeds the 16 MiB limit.": "Архив резервной копии превышает ограничение в 16 МиБ.",
      "Saved public key": "Сохранённый публичный ключ",
      "Active public key": "Действующий публичный ключ",
      "Copy public key": "Скопировать публичный ключ",
      "Copy saved key": "Скопировать сохранённый ключ",
      "Copy active key": "Скопировать действующий ключ",
      "Rotate key": "Сменить ключ",
      "Saved and active keys match.": "Сохранённый и действующий ключи совпадают.",
      "Saved key unavailable": "Сохранённый ключ недоступен",
      "Restart required": "Нужен перезапуск",
      "Not running": "Не запущен",
      "Unconfirmed": "Не подтверждён",
      "Read error": "Ошибка чтения",
      "Profile not running": "Профиль не запущен",
      "Active key unconfirmed": "Действующий ключ не подтверждён",
      "Saved key differs from the active key. Restart required.": "Сохранённый ключ отличается от действующего. Нужен перезапуск.",
      "Identity rotation unconfirmed. Reload keys before copying or rotating again.": "Результат смены ключа не подтверждён. Обновите список ключей перед копированием или повторной сменой.",
      "Token operation unconfirmed. Check the refreshed list and integration before retrying. A generated token value cannot be recovered.": "Результат операции с токеном не подтверждён. Проверьте обновлённый список и интеграцию перед повтором. Восстановить значение выданного токена невозможно.",
      "Minimum access:": "Минимальные права:",
      "This example changes the selected profile's MTU and requests a worker restart only when required.": "Этот пример изменяет MTU выбранного профиля и запрашивает перезапуск обработчика только при необходимости.",
      "Routes saved. Worker reload requested, not confirmed. Verify the reload before reconnecting the gateways.": "Маршруты сохранены. Обновление обработчика запрошено, но не подтверждено. Проверьте применение перед переподключением шлюзов.",
      "Route save unconfirmed. Preview the current routes again before retrying.": "Результат сохранения маршрутов не подтверждён. Проверьте текущий план маршрутов перед повтором.",
      "Update user": "Изменение пользователя",
      "Issue connection link": "Выдача ссылки подключения",
      "Reset password and issue connection link": "Сброс пароля и выдача ссылки подключения",
      "Save group": "Сохранение группы",
      "Save configuration": "Сохранение конфигурации",
      "Apply Quick Start": "Применение быстрого старта",
      "Restart worker": "Перезапуск обработчика",
      "Save lockout policy": "Сохранение политики блокировок",
      "Change direct peer policy": "Изменение политики прямой связи",
      "Save notification settings": "Сохранение настроек уведомлений",
      "Save outbound profile": "Сохранение исходящего профиля",
      "Apply routes": "Применить маршруты",
      "Subnet route update": "Применение маршрутов подсетей",

      "Access": "Доступ",
      "Monitoring only": "Только мониторинг",
      "VPN operator": "Оператор VPN",
      "This token only has VPN operator access": "Токен предоставляет только права оператора VPN",
      "Expected a valid user revision": "Укажите действительную ревизию записи пользователя",
      "The user changed or was removed. Reload and review before retrying.": "Пользователь изменён или удалён. Обновите список и проверьте запись перед повторной попыткой.",
      "page must be at least 1 and per_page must be between 1 and 200": "Номер страницы должен быть не меньше 1, а число строк — от 1 до 200",
      "Administrator": "Администратор",
      "Token lifetime": "Срок действия",
      "Until a date": "До даты",
      "Expiration date": "Дата окончания",
      "The token expires at the end of the selected day in your local time.": "Токен действует до конца выбранного дня по местному времени.",
      "Choose a valid future expiration date.": "Укажите дату окончания действия токена в будущем.",
      "Specify either an expiration date or a lifetime in days.": "Укажите дату окончания или срок в днях.",
      "Reissue": "Перевыпустить",
      "Revoke": "Отозвать",
      "Expires: {}": "Истекает: {}",
      "Expired at: {}": "Истёк: {}",
      "No expiry": "Бессрочный",
      "Token status is based on expiry. Revoked tokens are removed from the list.": "Состояние определяется сроком действия. Отозванные токены удаляются из списка.",
      "Last used: {}": "Последнее использование: {}",
      "No recorded use": "Использование не зафиксировано",
      "This token only has monitoring access": "Токен предоставляет доступ только к мониторингу",
      "This token has expired. Issue a new token.": "Срок действия токена истёк. Выпустите новый.",
      "VPN worker unavailable": "Обработчик VPN недоступен",
      "VPN worker recovered": "Обработчик VPN восстановился",
      "VPN access revoked": "Доступ к VPN отозван",
      "An active session ended because the account lost access to the profile.": "Активная сессия завершилась после отзыва доступа учётной записи к профилю.",
      "The VPN worker has not responded for at least 30 seconds.": "Обработчик VPN не отвечает не менее 30 секунд.",
      "The VPN worker responds again after an outage.": "Обработчик VPN снова отвечает после сбоя.",
      "Delivery history": "История отправок",
      "Delivery channel": "Канал доставки",
      "All channels": "Все каналы",
      "Date and time": "Дата и время",
      "Channel": "Канал",
      "Recipient": "Получатель",
      "Event": "Событие",
      "Result": "Результат",
      "Test notification": "Пробное уведомление",
      "Last successful delivery": "Последняя успешная отправка",
      "Discarded deliveries": "Отброшено отправок",
      "No deliveries recorded for this selection.": "В этом списке пока нет отправок.",
      "Configuration unavailable": "Конфигурация недоступна",
      "Last successful snapshot": "Последний успешный снимок",
      "Last snapshot": "Последний снимок",
      "Invalid API response": "Некорректный ответ API",
      "Operation result unconfirmed. Reload and verify before retrying.": "Результат операции не подтверждён. Обновите данные и проверьте состояние перед повторной попыткой.",
      "Saved configuration is unavailable; profile changes could not be verified.": "Сохранённая конфигурация недоступна; изменения профилей не удалось проверить.",
      "Client profiles unavailable": "Список клиентских профилей недоступен",
      "Reload current notification settings and keep your unsaved edits for review?": "Загрузить текущие настройки уведомлений и сохранить введённые изменения для проверки?",
      "Settings reloaded. Review your retained edits before saving.": "Настройки обновлены. Проверьте сохранённые в форме правки перед записью.",
      "{} additional notifications were omitted. Check the log.": "Пропущено дополнительных уведомлений: {}. Проверьте журнал.",
      "Worker delivery history is unavailable.": "История отправок обработчика недоступна.",
      "Notification": "Уведомление",
      "Delivered": "Доставлено",
      "Discarded": "Отброшено",
      "Rejected by destination": "Получатель отклонил запрос",
      "Delivery failed": "Ошибка доставки",
      "Delivery history unavailable": "История доставки недоступна",
      "TCP session diagnostics": "Диагностика TCP-сессии",
      "TCP diagnostics for {}": "Диагностика TCP для {}",
      "TCP session diagnostics unavailable": "Диагностика TCP-сессии недоступна",
      "Waiting for the first TCP socket samples.": "Ожидаем первые замеры TCP-сокетов.",
      "Socket {}": "Сокет {}",
      "Round-trip time": "Задержка RTT",
      "Minimum RTT": "Минимальный RTT",
      "TCP acknowledged bitrate": "Скорость подтверждения данных TCP",
      "Waiting to send": "Ожидает отправки",
      "Retransmissions in sample": "Повторные передачи за интервал",
      "Sample age": "Давность замера",
      "Socket {} replaced · {} ago": "Сокет {} заменён · {} назад",
      "Socket {} kept after candidate check · {} ago": "Сокет {} сохранён после проверки кандидата · {} назад",
      "{} ms": "{} мс",
      "{} Mbps": "{} Мбит/с",
      "Filter by group": "Отбор по группе",
      "All groups": "Все группы",
      "Filter by quota or expiry": "Отбор по квоте или сроку",
      "Any quota or expiry": "Все квоты и сроки",
      "At least 80% of quota": "Использовано от 80% квоты",
      "Quota used ≥ 80%": "От 80% квоты",
      "Expires within 14 days": "Истекает в течение 14 дней",
      "Expiry ≤ 14 days": "Срок ≤ 14 дней",
      "Last recorded traffic: {}": "Последний учтённый трафик: {}",
      "Invalid direct peer filter": "Некорректный фильтр прямой связи",
      "UDP packet processing": "Обработка пакетов UDP",
      "TUN pipeline": "Обработка пакетов TUN",
      "Packets in the last {} s": "Пакеты за последние {} с",
      "Total since worker start": "Всего с запуска обработчика",
      "UDP socket drops": "Потери в UDP-сокете",
      "Packet pool exhausted": "Закончились буферы пакетов",
      "Receive queue full": "Переполнена очередь приёма",
      "Oversized packets": "Пакеты сверх допустимого размера",
      "Unsupported packets": "Неподдерживаемые пакеты",
      "TUN write drops": "Потери при записи в TUN",
      "These counters cover the server's packet path. Network losses beyond the server are measured separately.": "Счётчики относятся к обработке пакетов на сервере. Потери на внешнем сетевом пути измеряются отдельно.",
      "Fragmented records": "Фрагментировано записей",
      "Created fragments": "Создано фрагментов",
      "TUN reader queue peak": "Пик очереди чтения TUN",
      "TUN writer queue peak": "Пик очереди записи TUN",
      "TUN packet pool budget": "Лимит памяти пула TUN",
      "Granted UDP receive buffers": "Выделенные буферы приёма UDP",
      "Direct UDP": "Прямой UDP",
      "Direct TCP": "Прямой TCP",
      "Via server": "Через сервер",
      "Outdated reports": "Устаревшие отчёты",
      "The totals count directions. One pair can use different paths in each direction.": "Сводка считает направления. Пути в двух направлениях одной пары могут различаться.",
      "Find user, VPN IP or subnet": "Найти пользователя, VPN-адрес или подсеть",
      "User, IP or subnet": "Пользователь, IP или подсеть",
      "Direct peer path": "Путь прямой связи",
      "All paths": "Все пути",
      "No reports": "Без отчётов",
      "No matching direct peers": "Подходящих пар не найдено",
      "Done": "Готово",
      "Auto": "Авто",
      "Prefer": "Предпочитать",
      "Loading…": "Загрузка…",
      "metric": "метрика",
      "Qeli client configuration QR code": "QR-код конфигурации клиента Qeli",
      "This client does not report its version": "Клиент не сообщает свою версию",
      "Self-reported by the client, not verified": "Версия указана клиентом без независимой проверки",
      "{} bonded streams": "Объединённых потоков: {}",
      "Server hostname: {}": "Имя сервера: {}",
      "Edit Group · {}": "Изменение группы · {}",
      "Profile {}": "Профиль {}",
      "journald (no file)": "journald (без файла)",
      "(expired)": "(срок истёк)",
      "Expired": "Срок истёк",
      "({}d)": "({} дн.)",
      "{}d": "{} дн.",
      "{}s": "{} с",
      "{} s": "{} с",
      "{}m": "{} мин",
      "{}m {}s": "{} мин {} с",
      "{}h {}m": "{} ч {} мин",
      "{}d {}h": "{} дн. {} ч",
      "{}d {}h {}m": "{}д {}ч {}м",
      "peak {} Mbps": "пик {} Мбит/с",
      "−{}s … now": "−{} с … сейчас",
      "Enter a non-negative whole number for the quota.": "Введите для квоты целое неотрицательное число.",
      "Enter a non-negative whole number of days.": "Введите целое неотрицательное число дней.",
      "Enter a valid expiry date.": "Введите корректную дату окончания срока.",
      "could not allocate a unique RFC 4193 IPv6 prefix for the clone": "Не удалось подобрать свободный префикс IPv6 по RFC 4193 для копии профиля",
      "Bind": "Привязка",
      "Roaming": "Роуминг",
      "Unblock {}?": "Разблокировать {}?",
      "Client log unavailable": "Журнал клиента недоступен",
      "data-plane worker unavailable": "Процесс обработки трафика недоступен",
      "REALITY TLS 1.3 with a genuine HTTP/2 streaming carrier and randomized batching. Server authentication uses qeli identity proof and the pinned key; no transport is literally indistinguishable. Best default.": "REALITY TLS 1.3 с настоящим потоком HTTP/2 и случайной группировкой данных. Клиент проверяет криптографическое подтверждение подлинности сервера Qeli по закреплённому ключу. У любого транспорта могут быть отличимые признаки. Рекомендуется по умолчанию.",
      "fake-TLS with shallow QUIC-shaped compatibility framing — not genuine QUIC or HTTP/3. Best for mobile.": "fake-TLS с форматом заголовков, похожим на QUIC для совместимости. Сходство с QUIC ограничено заголовками. Рекомендуется для мобильных подключений.",
      "Status refresh": "Обновление статуса",
      "Last update": "Обновлено",
      "Profiles needing attention": "Профили требуют внимания",
      "Has active sessions": "Есть сессии",
      "No active sessions": "Без активных сессий",
      "Session totals unavailable": "Сводка сессий недоступна",
      "Session totals are temporarily unavailable.": "Сводка по сессиям временно недоступна.",
      "Loading profiles…": "Загружаем профили…",
      "No transport profiles configured.": "Транспортные профили не настроены.",
      "Session traffic": "Трафик сессий",
      "Direct pairs": "Прямые пары",
      "Pairs with a fresh direct UDP or TCP report in at least one direction": "Пары со свежим отчётом о прямом UDP или TCP хотя бы в одном направлении",
      "Profile details": "Подробности профиля",
      "Overview": "Обзор",
      "Packets dropped by server": "Пакеты отброшены сервером",
      "Packets dropped by server in the last 60 s": "Отброшено сервером за 60 с",
      "Warnings and notes": "Предупреждения и примечания",
      "Traffic and drops cover currently connected sessions.": "Трафик и отброшенные пакеты учитываются по текущим сессиям.",
      "UDP receive queue": "Очередь приёма UDP",
      "Peak queue depth": "Пиковая глубина очереди",
      "Queue wait p95": "Время ожидания p95",
      "Dequeued packets": "Пакеты, извлечённые из очереди",
      "Cancelled packets": "Отменённые пакеты",
      "Queue wait measures packet handoff inside the server.": "Время ожидания измеряется при передаче пакетов внутри сервера.",
      "Showing the last successful snapshot": "Показаны данные последнего успешного запроса",
      "Could not load transport status": "Не удалось загрузить состояние транспорта",
      "Invalid transport health response": "Некорректный ответ о состоянии транспорта",
      "Loading direct peer status…": "Загружаем состояние прямых связей…",
      "Direct peer policy": "Политика прямой связи",
      "Tunnel MTU": "MTU туннеля",
      "Launch a profile": "Запуск профиля",
      "Choose a masking mode. The panel checks the interface, subnet and port, then saves the profile and requests a worker restart.": "Выберите режим маскировки. Панель проверит интерфейс, подсеть и порт, затем сохранит профиль и запросит перезапуск воркера.",
      "What the profile includes": "Что входит в профиль",
      "Quick Start configures TUN, NAT, DNS, MTU 1400 and authenticated roaming. TCP profiles also enable stream bonding.": "Быстрый старт настраивает TUN, NAT, DNS, MTU 1400 и роуминг с аутентификацией. В TCP-профилях также включается объединение потоков.",
      "Choose which server events to send to Telegram or a webhook. Each channel has separate settings and a test button.": "Выберите события сервера для отправки в Telegram или webhook. У каждого канала свои настройки и кнопка проверки.",
      'Created': 'Создан',
      'Paused': 'Приостановлено',
      'Revocation pending': 'Ожидается отзыв разрешения',
      'Selected server path': 'Направлено на серверный путь',
      'User settings saved': 'Настройки пользователя сохранены',
      'Saved peer policy': 'Сохранённая политика',
      'Worker peer policy': 'Политика воркера',
      'Direct forwarding allowed': 'Прямая пересылка разрешена',
      'Direct peer policy changed in another session': 'Политика прямой связи изменена в другом сеансе панели',
      'Worker direct peer policy confirmed': 'Воркер подтвердил политику прямой связи',
      'Saved, but worker reload could not be queued': 'Сохранено, но запрос перечитывания воркером не принят',
      'Saved, but the worker rejected its last reload': 'Сохранено, но воркер отклонил последнее перечитывание',
      'Saved, waiting for worker confirmation': 'Сохранено, ожидается подтверждение от воркера',
      'Resume auto refresh': 'Возобновить автообновление',
      'Automatic refresh paused after repeated read errors. Your displayed data is retained.': 'Автообновление приостановлено после повторных ошибок чтения. Показанные данные сохранены.',
      'Offline first': 'Сначала не в сети',
      'Least data used': 'Меньше трафика',
      'Address ascending': 'Адреса по возрастанию',
      'Address descending': 'Адреса по убыванию',
      'Highest bandwidth': 'Выше лимит скорости',
      'Lowest bandwidth': 'Ниже лимит скорости',
      'Group Z–A': 'Группа Я–А',
      'Profiles A–Z': 'Профили А–Я',
      'Profiles Z–A': 'Профили Я–А',
      'Most sessions': 'Больше сессий',
      'Fewest sessions': 'Меньше сессий',
      'Newest users': 'Сначала новые',
      'Oldest users': 'Сначала старые',
      "Invalid INI section": "Некорректная секция INI",
      "Duplicate [qeli] section": "Повторная секция [qeli]",
      "INI key before [qeli]": "Параметр INI до секции [qeli]",
      "Expected INI key = value": "Ожидается строка INI: ключ = значение",
      "Duplicate INI key: ": "Повторный параметр INI: ",
      "Invalid INI boolean: ": "Некорректное логическое значение INI: ",
      "Invalid INI number: ": "Некорректное число INI: ",
      "Missing [qeli] section": "Отсутствует секция [qeli]",
      // ── chrome / nav ──
      'Dashboard': 'Панель',
      'Users': 'Пользователи',
      'Config': 'Конфигурация',
      'Configuration': 'Конфигурация',
      'Session expired — please reload the page': 'Сессия истекла. Обновите страницу.',
      'Network error — the server may be restarting': 'Ошибка сети. Возможно, сервер перезапускается.',
      "Use a separate token for each integration. Monitoring tokens can check VPN readiness and read metrics. VPN operators can manage VPN accounts and sessions.": "Выдавайте отдельный токен каждой интеграции. Токены мониторинга проверяют готовность VPN и читают метрики. Операторы VPN управляют учётными записями и сессиями.",
      "enabled VPN profiles are not ready": "Включённые профили VPN ещё не готовы",
      'API tokens': 'Токены API',
      'Qeli API token:': 'Токен API Qeli:',
      'VPN password for': 'Пароль VPN для',
      'Read the configuration and its revision together.': 'Прочитайте конфигурацию вместе с её ревизией.',
      'Change only the selected profile and preserve the original revision.': 'Измените только выбранный профиль и сохраните исходную ревизию.',
      'Missing configuration revision': 'Отсутствует ревизия конфигурации',
      'Expected one profile named': 'Ожидался один профиль с именем',
      'Stop on a stale revision or other save failure.': 'При конфликте ревизии или ошибке сохранения остановите выполнение.',
      'Review the saved settings and use the panel to restart Qeli.': 'Проверьте сохранённые настройки и перезапустите Qeli через панель.',
      'Set {} first.': 'Сначала задайте {}.',
      'Qeli rejected the request': 'Qeli отклонил запрос',
      'The API token limit has been reached': 'Достигнут лимит токенов API',
      'Token name must contain 1–64 characters without control characters or surrounding spaces': 'Имя токена должно содержать от 1 до 64 символов без управляющих символов и пробелов по краям',
      'Each token grants administrator access. Use a separate token for each integration.': 'Каждый токен даёт права администратора. Используйте отдельный токен для каждой интеграции.',
      'Base URL': 'Базовый URL',
      'Copy URL': 'Скопировать URL',
      'Create token': 'Создать токен',
      'Copy token': 'Скопировать токен',
      'Loading tokens…': 'Загружаем токены…',
      'Loading methods…': 'Загружаем методы…',
      'Filter by HTTP method': 'Фильтр по HTTP-методу',
      'All methods': 'Все методы',
      'Back to methods': 'К списку методов',
      'Copy full method URL': 'Скопировать полный URL метода',
      'Example request': 'Пример запроса',
      'Copy request': 'Скопировать запрос',
      'Bash command': 'Команда Bash',
      'Set QELI_API_TOKEN in the same shell before running the request.': 'Задайте QELI_API_TOKEN в той же оболочке перед запуском запроса.',
      'Copy token setup': 'Скопировать ввод токена',
      'Save the JSON body as request.json before running this request.': 'Перед запуском сохраните тело JSON в файле request.json.',
      "This example changes the selected profile's MTU and requests a worker restart.": 'Пример меняет MTU выбранного профиля и запрашивает перезапуск VPN-процесса.',
      'URL copied': 'URL скопирован',
      'Method URL copied': 'URL метода скопирован',
      'Request copied': 'Запрос скопирован',
      'Token setup copied': 'Команда для ввода токена скопирована',
      'API methods': 'Методы API',
      'Methods': 'Методы',
      'Token name': 'Имя токена',
      'Issue token': 'Выпустить токен',
      'Copy this token now. Its value is shown only once.': 'Скопируйте токен. Его значение показывается только один раз.',
      'Issued at': 'Выпущен',
      'Rotate token': 'Перевыпустить токен',
      'Revoke token': 'Отозвать токен',
      'No API tokens issued.': 'Токены API ещё не выпущены.',
      'Search API methods': 'Поиск по методам API',
      'No matching API methods.': 'Подходящих методов API нет.',
      'Invalid API method response': 'Некорректный ответ со списком методов API',
      'Invalid API token response': 'Некорректный ответ API токенов',
      'The current token for "{}" will stop working immediately.': 'Текущий токен «{}» немедленно перестанет действовать.',
      'Token copied': 'Токен скопирован',
      'Select the token and copy it manually.': 'Выделите токен и скопируйте его вручную.',
      'Sign in to the panel as administrator': 'Войдите в панель как администратор',
      'Use HTTPS or a loopback SSH tunnel to manage tokens': 'Для управления токенами используйте HTTPS или локальный SSH-туннель',
      'API token store is unavailable': 'Хранилище токенов API недоступно',
      'A token with this name already exists': 'Токен с таким именем уже существует',
      'API token not found': 'Токен API не найден',
      'Client': 'Клиент',
      'Client connections': 'Клиентские подключения',
      'Logs': 'Журнал',
      'Log out': 'Выйти',
      'Server online': 'Сервер онлайн',
      'Server offline': 'Сервер офлайн',
      'Inbound sessions:': 'Входящих сессий:',
      'Auto-refresh': 'Автообновление',
      'Language': 'Язык',
      'Qeli VPN': 'Qeli VPN',

      // ── update banner (opt-in) ──
      'Update available:': 'Доступна новая версия:',
      'View release': 'Открыть релиз',
      'Dismiss': 'Скрыть',
      'Copy': 'Копировать',
      'Copy command': 'Копировать команду',
      'Copy link': 'Скопировать ссылку',
      'Copy short ID': 'Скопировать Short ID',
      'Copy obfuscation key': 'Скопировать ключ обфускации',
      'Command copied': 'Команда скопирована',
      'Run from the updater directory on the Linux host.':
        'Запустите из папки со скриптом на Linux-хосте.',
      'Update instructions': 'Инструкция по обновлению',
      'Copy failed': 'Не удалось скопировать',

      // ── login ──
      'Admin panel': 'Панель администратора',
      'Username': 'Имя пользователя',
      'Password': 'Пароль',
      'Sign in': 'Войти',
      'Qeli VPN · secure management': 'Qeli VPN · защищённое управление',
      'Enter a username and password': 'Введите имя пользователя и пароль',
      'Sign in failed': 'Не удалось войти',
      'Invalid username or password': 'Неверное имя пользователя или пароль',

      // ── quick start page ──
      'Quick start — launch any masking mode in one click': 'Быстрый старт — запуск любого режима маскировки в один клик',
      'Each row is a complete masking mode. Click Launch and the panel builds a ready profile — TUN interface, NAT egress, in-tunnel DNS, an IP pool and the full obfuscation stack with the curated stealth posture (Poisson flow-shaping instead of a fixed heartbeat, MTU 1400, stream bonding on TCP) — then saves it and restarts the server.':
        'Каждая строка — полноценный режим маскировки. Нажмите Launch, и панель соберёт готовый профиль: интерфейс TUN, NAT-выход, DNS внутри туннеля, пул IP и полный стек обфускации с подобранной stealth-постурой (пуассоновский шейпинг вместо фиксированного heartbeat, MTU 1400, бондинг потоков на TCP) — затем сохранит его и перезапустит сервер.',
      'Every newly created Quick Start profile enables authenticated session roaming. Clients use auto by default and reconnect normally when a platform, network or legacy peer cannot migrate the live session.':
        'Каждый новый профиль Quick Start включает аутентифицированный роуминг сессии. Клиенты по умолчанию используют auto и штатно переподключаются, если платформа, сеть или устаревший пир не позволяют перенести активную сессию.',
      'Each mode gets its own interface, subnet and port, so they never collide — launch as many as you like and clients pick whichever port suits their network. After a server is up, add users and share a qeli:// link or QR; for full manual control over every option, open the config.':
        'У каждого режима свой интерфейс, подсеть и порт, поэтому они не конфликтуют — поднимайте сколько угодно, клиенты сами выберут подходящий их сети порт. После запуска сервера добавьте пользователей и поделитесь ссылкой qeli:// или QR; для полного ручного контроля над каждым параметром откройте конфигурацию.',
      'Modes are independent — running several at once is the recommended production layout (it is exactly what server-multiprofile.conf.example ships). A client connects to whichever port gets through its network.':
        'Режимы независимы — запуск нескольких сразу это рекомендованная боевая схема (ровно то, что поставляется в server-multiprofile.conf.example). Клиент подключается к тому порту, который проходит через его сеть.',
      'flagship': 'флагман',
      'server is live': 'сервер запущен',
      'is running on': 'работает на',
      'REALITY short_id': 'REALITY short_id',
      '— set reality_sid to this on every client': '— задайте этим reality_sid на каждом клиенте',
      'obfs pre-shared key': 'предобщий ключ obfs',
      '— set obfs_key to this on every client': '— задайте этим obfs_key на каждом клиенте',
      "Clients also need the server's pinned public key — run qeli show-identity on the server. Then add users below and share a QR/link from the Users page.":
        'Клиентам также нужен пиннингованный публичный ключ сервера — выполните qeli show-identity на сервере. Затем добавьте пользователей ниже и поделитесь QR/ссылкой со страницы «Пользователи».',
      'Mobile / LTE clients: the large handshake can black-hole behind a sub-1500 path MTU. On the server apply the OS tuning (outer-port MSS clamp + BBR/PMTU probing) — see docs/*/manuals/PANEL.md → "Mobile / LTE" or CONFIG.md → "sysctl + iptables". The install-qeli-server.sh installer does this automatically.':
        'Клиенты на Mobile / LTE: крупное рукопожатие может «провалиться» при path MTU ниже 1500. На сервере примените тюнинг ОС (MSS-clamp по внешнему порту + BBR/PMTU-зондирование) — см. docs/*/manuals/PANEL.md → «Mobile / LTE» или CONFIG.md → «sysctl + iptables». Установщик install-qeli-server.sh делает это автоматически.',
      'Open config': 'Открыть конфиг',
      'Add users': 'Добавить пользователей',
      'Close': 'Закрыть',
      'Port already in use': 'Порт уже используется',
      'Port {port} is already used by profile {name}. Change its port in Configuration first, then launch again.':
        'Порт {port} уже занят профилем {name}. Сначала измените его порт в Конфигурации, затем запустите снова.',

      // ── transport health / structured client diagnostics ──
      'Live server sessions joined with the effective, secret-free transport configuration. Open a profile to inspect MTU, DNS, routing, buffers and masking.':
        'Текущие серверные сессии вместе с эффективной конфигурацией транспорта без секретов. Откройте профиль, чтобы проверить MTU, DNS, маршрутизацию, буферы и маскировку.',
      'Total profiles': 'Всего профилей',
      'Profiles with clients': 'Профили с клиентами',
      'Active sessions': 'Активные сессии',
      'Warnings': 'Предупреждения',
      'Server to clients': 'Сервер → клиенты',
      'Clients to server': 'Клиенты → сервер',
      'Dropped by server': 'Отброшено сервером',
      'Configured transport profiles, including disabled profiles.': 'Настроенные транспортные профили, включая отключённые.',
      'Profiles that currently have at least one authenticated session.': 'Профили, в которых сейчас есть хотя бы одна аутентифицированная сессия.',
      'Authenticated client sessions across all profiles.': 'Аутентифицированные клиентские сессии во всех профилях.',
      'Current configuration or runtime warnings across all profiles.': 'Текущие предупреждения конфигурации или выполнения во всех профилях.',
      'IP payload sent by the server to connected clients.': 'IP-данные, отправленные сервером подключённым клиентам.',
      'IP payload received by the server from connected clients.': 'IP-данные, полученные сервером от подключённых клиентов.',
      'Outbound packets dropped by server backpressure or rate limiting.': 'Исходящие пакеты, отброшенные сервером из-за обратного давления или ограничения скорости.',
      'To clients': 'К клиентам',
      'From clients': 'От клиентов',
      'Live server sessions joined with the effective, secret-free transport configuration. Expand a profile to inspect MTU, DNS, routing, buffers and masking.':
        'Текущие серверные сессии вместе с эффективной конфигурацией транспорта без секретов. Разверните профиль, чтобы проверить MTU, DNS, маршрутизацию, буферы и маскировку.',
      'Search profiles': 'Поиск профилей',
      'Profile enabled': 'Профиль включён',
      'IPv6 forwarding interface': 'Интерфейс IPv6-пересылки',
      'NDP proxy interface': 'Интерфейс NDP-прокси',
      'NAT interface': 'Интерфейс NAT',
      'Recordizer policy': 'Политика Recordizer',
      'Allowed IP or CIDR': 'Разрешённый IP или CIDR',
      'Allowed browser origin': 'Разрешённый источник браузера',
      'Trusted proxy address': 'Адрес доверенного прокси',
      'Extra listener': 'Дополнительный адрес прослушивания',
      'Excluded IPv6 address': 'Исключённый IPv6-адрес',
      'Excluded IP': 'Исключённый IP',
      'Reservation username': 'Пользователь для резервирования',
      'Reserved IPv4 address': 'Зарезервированный IPv4-адрес',
      'Reserved IPv6 address': 'Зарезервированный IPv6-адрес',
      'Route network': 'Сеть маршрута',
      'Route gateway': 'Шлюз маршрута',
      'Route metric': 'Метрика маршрута',
      'Route description': 'Описание маршрута',
      'DNS server pushed to clients': 'DNS-сервер для отправки клиентам',
      'Upstream DNS server': 'Внешний DNS-сервер',
      'Blocked domain': 'Заблокированный домен',
      'Accepted short_id': 'Допустимый short_id',
      'Round size (bytes)': 'Размер округления (байты)',
      'Remove item': 'Удалить запись',
      'Select user {}': 'Выбрать пользователя {}',
      'Select users on this page': 'Выбрать пользователей на странице',
      'Active blocks': 'Активные блокировки',
      'Line limit': 'Лимит строк',
      'Rows per page': 'Строк на странице',
      'Sort by': 'Сортировка',
      'Filter by profile': 'Фильтр по профилю',
      'Reset filters': 'Сбросить фильтры',
      'Masking mode': 'Режим маскировки',
      'Filter by state': 'Фильтр по состоянию',
      'All states': 'Все состояния',
      'Active': 'Активен',
      'Fixed': 'Фиксированный',
      'Static': 'Статика',
      'Ready': 'Готов',
      'Unavailable': 'Недоступен',
      'Refreshing…': 'Обновление…',
      'Sessions': 'Сессии',
      'Alerts': 'Предупреждения',
      'Sent': 'Отправлено',
      'Received': 'Принято',
      'Dropped': 'Потеряно',
      'Configured profiles are shown, but their listeners and sessions cannot be verified.':
        'Настроенные профили показаны, но проверить их слушатели и сессии невозможно.',
      'No profiles match the current filter.': 'Нет профилей, соответствующих фильтру.',
      'Requested profile "{}" was not found.': 'Профиль «{}» из ссылки не найден.',
      'Page {}': 'Страница {}',
      "Discard unsaved changes?": "Отменить несохранённые изменения?",
      "Discard unsaved changes and log out?": "Отменить несохранённые изменения и выйти?",
      "Discard": "Отменить изменения",
      "Traffic": "Трафик",
      "7 days": "7 дней",
      "30 days": "30 дней",
      "90 days": "90 дней",
      "365 days": "365 дней",
      "730 days": "730 дней",
      "Time online": "В сети",
      "History refresh failed. Showing previously loaded data.": "Не удалось обновить историю. Показаны ранее загруженные данные.",
      "History range: {} – {}": "Период: {} – {}",
      "Recorded completed sessions only. Sessions already active when recording starts and interruptions may be missing.": "Только записанные завершённые сессии. Подключения, активные при включении записи, и данные за время сбоев могут отсутствовать.",
      "Session recording is not confirmed. History may be incomplete.": "Запись сессий не подтверждена. История может быть неполной.",
      "Session recording observed since: {}": "Запись сессий наблюдается с: {}",
      "Known missed sessions (all users): {}": "Известные пропущенные сессии (все пользователи): {}",
      "Known missed sessions: {}": "Известные пропущенные сессии: {}",
      "Last recording interruption: {} – {}": "Последний перерыв записи: {} – {}",
      "No recorded completed sessions for this period.": "Нет записанных завершённых сессий за этот период.",
      "Statistics settings changed. Reload before saving.": "Настройки статистики изменены другим администратором. Загрузите актуальные настройки и проверьте их перед сохранением.",
      "Statistics settings revision required. Reload before saving.": "Не удалось подтвердить версию настроек статистики. Загрузите настройки заново.",
      "Reload settings": "Загрузить настройки заново",
      "Check again in {}s": "Повторить через {} с",
      "Restart permission checked: {}": "Права перезапуска проверены: {}",
      "Cached result": "Результат из кеша",
      "History may be incomplete": "История может быть неполной",
      "Session recording has not been confirmed or sessions were missed. Check the server log.": "Запись сессий не подтверждена или часть сессий пропущена. Проверьте журнал сервера.",
      "To client": "К клиенту",
      "From client": "От клиента",
      "Recording is disabled. Previously recorded history remains available.": "Запись выключена. Ранее сохранённая история остаётся доступной.",
      "Traffic rollups are not available on this server.": "Агрегированная статистика трафика недоступна на этом сервере.",
      "No recorded traffic for this period.": "Нет записей трафика за этот период.",
      "Observed traffic only. Missing intervals and counter resets may make history incomplete. Accounting and quotas are unchanged.": "Только зафиксированный трафик. Пропуски и сбросы счётчиков могут делать историю неполной. Учёт и квоты не изменяются.",
      "Counter discontinuities: {}": "Разрывы счётчиков: {}",
      "Completed sessions only. Active sessions are shown on the dashboard.": "Только завершённые сессии. Активные подключения показаны на дашборде.",
      "No completed sessions for this period.": "Нет завершённых сессий за этот период.",
      "Started": "Начало",
      "Ended": "Окончание",
      "Session history unavailable": "История сессий недоступна",
      "Session history unavailable or invalid range": "История сессий недоступна или задан неверный период",
      "Statistics history is busy": "Хранилище статистики занято",
      "Listener port": "Порт слушателя",
      "The default is the existing primary port or the preset port. Other additional listeners are preserved. Configured port conflicts are checked again on save.": "По умолчанию используется текущий основной порт или порт шаблона. Другие дополнительные слушатели сохраняются. Конфликты портов в конфигурации повторно проверяются при сохранении.",
      "Quick Start port must be an integer from 1 to 65535": "Порт быстрого старта должен быть целым числом от 1 до 65535.",
      "This server does not support custom Quick Start ports.": "Этот сервер не поддерживает выбор порта в быстром старте.",
      "This profile already exists. Quick Start keeps credentials and other settings, applies the selected primary port, enables it and restarts the server.": "Этот профиль уже существует. Быстрый старт сохранит ключи и другие настройки, применит выбранный основной порт, включит профиль и перезапустит сервер.",
      "This profile already exists. Quick Start keeps credentials, applies the selected port and IP mode, enables it and restarts the server.": "Этот профиль уже существует. Быстрый старт сохранит ключи, применит выбранный порт и режим IP, включит профиль и перезапустит сервер.",
      "Read-only checks. The panel does not restart services, modify permissions or execute commands.": "Проверки только для чтения. Панель не перезапускает службы, не изменяет права и не выполняет команды.",
      "Read-only checks. The panel does not restart services, modify permissions or apply suggested commands.": "Проверки только для чтения. Панель не перезапускает службы, не изменяет права и не выполняет предложенные команды.",
      "Diagnostics": "Диагностика",
      "Service readiness": "Готовность служб",
      "Not checked yet": "Проверка ещё не выполнена",
      "Updated: {}": "Обновлено: {}",
      "Worker and enabled VPN profiles.": "Обработчик и включённые профили VPN.",
      "Permission to restart the Qeli service.": "Право на полный перезапуск службы Qeli.",
      "SQLite history recording and availability.": "Запись и доступность истории SQLite.",
      "Could not read VPN readiness. Check the server connection and try again.": "Не удалось получить состояние VPN. Проверьте связь с сервером и повторите проверку.",
      "Could not read statistics storage status. Check the server connection and try again.": "Не удалось получить состояние хранилища. Проверьте связь с сервером и повторите проверку.",
      "The VPN worker and all enabled listeners are ready.": "Обработчик и все включённые слушатели готовы.",
      "No VPN profile is enabled. Enable a profile in Configuration.": "Нет включённых профилей VPN. Включите нужный профиль в конфигурации.",
      "The worker is running, but enabled listeners are not ready. Check transport status.": "Обработчик запущен, но слушатели не готовы. Проверьте состояние транспорта.",
      "The VPN worker is not responding. Check the server log.": "Обработчик VPN не отвечает. Проверьте журнал сервера.",
      "Restart permitted": "Разрешён",
      "Qeli has permission to request a full service restart.": "Qeli имеет право запрашивать полный перезапуск службы.",
      "Run the command below as a server administrator, then check again.": "Выполните команду на сервере от имени администратора, затем повторите проверку.",
      "Ask the server administrator to check the restart permissions.": "Обратитесь к администратору сервера для проверки прав на перезапуск.",
      "Administrator command": "Команда администратора",
      "Read-only diagnostic command": "Команда диагностики",
      "systemctl missing": "Нет systemctl",
      "Service: {}": "Служба: {}",
      "Service user: {}": "Пользователь службы: {}",
      "Storage error": "Ошибка хранилища",
      "Statistics storage is not available. Check the server log and the SQLite database.": "Хранилище статистики недоступно. Проверьте журнал сервера и базу SQLite.",
      "Historical metrics and user statistics are recorded in SQLite.": "История метрик и статистика пользователей записываются в SQLite.",
      "History is not being recorded. Live metrics and traffic accounting are independent.": "История не записывается. Текущие метрики и учёт трафика работают независимо.",
      "Open statistics settings": "Настройки статистики",
      "Read-only checks. No services are restarted and permissions are not changed.": "Проверки только для чтения. Службы не перезапускаются, права не изменяются.",
      "VPN service": "Служба VPN",
      "Permission denied": "Нет прав",
      "Container host": "Хост контейнера",
      "Manual restart": "Ручной перезапуск",
      "Statistics storage": "Хранилище статистики",
      "Recording enabled": "Запись включена",
      "Recording disabled": "Запись выключена",
      "Some diagnostic checks are unavailable.": "Часть диагностических проверок недоступна.",
      "Profiles not ready": "Профили не готовы",
      'Streams': 'Потоки',
      'Hide details': 'Скрыть подробности',
      'Show details': 'Показать подробности',
      'Tunnel and routing': 'Туннель и маршрутизация',
      'Device': 'Устройство',
      'Address / pool': 'Адрес / пул',
      'Queues': 'Очереди',
      'Automatic': 'Автоматически',
      'TX queue': 'Очередь TX',
      'Advertised routes': 'Анонсируемые маршруты',
      'Transport settings': 'Настройки транспорта',
      'DNS proxy': 'DNS-прокси',
      'Use the profile DNS proxy': 'DNS-прокси профиля',
      'HTTP Host': 'Имя хоста HTTP',
      'The TCP junk packet count must match the server.': 'В TCP число служебных пакетов должно совпадать с сервером.',
      'DNS listen': 'DNS-слушатель',
      'DNS upstreams': 'Внешние DNS',
      'None': 'Нет',
      'Heartbeat': 'Контроль соединения',
      'Fragmentation': 'Фрагментация',
      'Traffic shaping': 'Шейпинг трафика',
      'Buffers and limits': 'Буферы и лимиты',
      'TCP send / receive': 'TCP отправка / приём',
      'UDP send / receive': 'UDP отправка / приём',
      'TUN read': 'Чтение TUN',
      'Max clients': 'Макс. клиентов',
      'Handshake timeout': 'Тайм-аут рукопожатия',
      'Idle timeout': 'Тайм-аут простоя',
      'Outbound connection summary': 'Сводка исходящих подключений',
      'Transport health is unavailable': 'Данные о состоянии недоступны',
      'Failed to load transport health: ': 'Не удалось загрузить состояние транспорта: ',
      'The data-plane worker is unavailable; this profile cannot accept tunnels.':
        'Рабочий процесс data plane недоступен; профиль не может принимать туннели.',
      "This profile's listeners are not ready. Check the server log.":
        'Слушатели этого профиля не готовы. Проверьте журнал сервера.',
      'NAT is enabled but iptables is unavailable; full-tunnel internet egress will fail.':
        'NAT включён, но iptables недоступен; выход в интернет через full-tunnel не заработает.',
      'UDP receive buffering is automatic but starts from the OS default; verify kernel buffer ceilings under load.':
        'Буфер приёма UDP автоматический, но начинается со значения ОС; проверьте потолки буферов ядра под нагрузкой.',
      'Heartbeat, shaping and idle timeout are all disabled; a dead peer may remain allocated indefinitely.':
        'Heartbeat, шейпинг и тайм-аут простоя выключены; мёртвый peer может остаться выделенным навсегда.',
      'Transport diagnostics': 'Диагностика транспорта',
      'Network': 'Сеть',
      'Connected': 'Подключён',
      'Disconnected': 'Отключён',
      'Connecting': 'Подключение',
      'Unknown': 'Неизвестно',
      'NDP is disabled in this draft mode. Saving keeps it off; switching back before saving restores your settings.': 'В выбранном режиме NDP отключён. При сохранении он останется выключенным; возврат к прежнему режиму до сохранения восстановит настройки.',
      'Full tunnel for this server': 'Полный туннель для этого сервера',
      'All traffic from this host will use the VPN. Connecting can interrupt SSH and access to this panel.': 'Весь трафик этого узла пойдёт через VPN. Подключение может прервать SSH и доступ к панели.',
      'Split tunnel: no default route is added. Server routes may still be accepted.': 'Раздельный туннель: маршрут по умолчанию не добавляется. Маршруты сервера могут приниматься.',
      'User limits unavailable. Reload before editing.': 'Лимиты пользователя недоступны. Обновите данные перед редактированием.',
      'Empty inherits the group networks. Access is unrestricted only if neither the user nor the group restricts it.': 'Пустой список наследует сети группы. Доступ не ограничен, только если ограничений нет ни у пользователя, ни у группы.',
      'Server IPv4 transit without NAT': 'Транзитная IPv4-маршрутизация сервера без NAT',
      'Enable IPv4 forwarding between the tunnel and other networks, preserving source addresses. This does not add routes on clients.': 'Включает IPv4-маршрутизацию между туннелем и другими сетями с сохранением исходных адресов. Не добавляет маршруты клиентам.',
      'Needs attention': 'Требует внимания',
      'Traffic and network': 'Трафик и сеть',
      'Diagnostics and log': 'Диагностика и журнал',
      'Error or retrying': 'Ошибка или повтор подключения',
      'Process running; connecting': 'Процесс запущен, идёт подключение',
      'Telemetry outdated': 'Данные диагностики устарели',
      'Network cleanup unconfirmed': 'Очистка сети не подтверждена',
      'Some diagnostic details were omitted to fit the report.': 'Часть подробностей не поместилась в отчёт.',
      'Starting client': 'Запуск клиента',
      'Connecting and authenticating': 'Подключение и авторизация',
      'Applying network plan': 'Применение сетевого плана',
      'Tunnel running': 'Туннель работает',
      'Waiting before retry': 'Ожидание повторного подключения',
      'Connection failed': 'Ошибка подключения',
      'Stopping client': 'Остановка клиента',
      'Client stopped': 'Клиент остановлен',
      'Unknown client state': 'Неизвестное состояние клиента',
      'Connection stage': 'Этап подключения',
      'Connection stage unavailable': 'Этап подключения недоступен',
      'No diagnostic timestamp': 'Время диагностики неизвестно',
      'Last session snapshot': 'Снимок последней сессии',
      'Stale snapshot': 'Устаревший снимок',
      'Updated': 'Обновлено',
      'Session totals': 'За сессию',
      'Network plan unavailable': 'Сетевой план недоступен',
      'Last reported plan': 'Последний переданный план',
      'Split tunnel': 'Раздельный туннель',
      'Retry delay (seconds)': 'Задержка повтора, с',
      'Last session snapshot. It does not describe an active tunnel.': 'Снимок последней сессии. Он не описывает активный туннель.',
      'Structured diagnostics unavailable. The log may contain the reason.': 'Структурированная диагностика недоступна. Причина может быть в журнале.',
      'Recent client log': 'Последние сообщения клиента',
      'Copy shown log': 'Скопировать показанный лог',
      'Session expired. Reload the page.': 'Сессия истекла. Обновите страницу.',
      'Download full log': 'Скачать полный лог',
      'Downloading log…': 'Скачивание журнала…',
      'Shown log copied': 'Показанный фрагмент скопирован',
      'Clipboard unavailable': 'Буфер обмена недоступен',
      'Could not copy the log. Select the text and copy it manually.': 'Не удалось скопировать журнал. Выделите текст и скопируйте вручную.',
      'Could not download the full log.': 'Не удалось скачать полный журнал.',
      'Unexpected log download response.': 'Сервер вернул неожиданный ответ вместо журнала.',
      'Full log download started': 'Скачивание полного журнала начато',
      'Review server addresses and usernames before sharing.': 'Перед отправкой проверьте адреса серверов и имена пользователей.',
      'Refresh log': 'Обновить журнал',
      'Up to 120 lines (64 KiB) in the preview. Download saves the entire current log file.': 'В предпросмотре до 120 строк, не более 64 КиБ. Скачивается весь текущий файл журнала.',
      'Client log unavailable or empty.': 'Журнал клиента недоступен или пуст.',
      'VPN block list unavailable; showing the last snapshot': 'Список блокировок VPN недоступен; показан последний снимок',
      'Details': 'Подробнее',
      'State': 'Состояние',
      'Last reported state': 'Последнее переданное состояние',
      'Reconnects': 'Переподключения',
      'Negotiated network plan': 'Согласованный сетевой план',
      'Carrier address': 'Внешний адрес',
      'Tunnel address': 'Адрес туннеля',
      'Gateway': 'Шлюз',
      'Full tunnel': 'Полный туннель',
      'Kill switch': 'Блокировка обхода VPN',
      'Multipath': 'Многоканальный режим',
      'UDP kernel drops': 'Потери UDP в ядре',
      'UDP internal drops': 'Внутренние потери UDP',
      'UDP receive buffer': 'Буфер приёма UDP',
      'DNS servers': 'DNS-серверы',
      'Effective routes': 'Эффективные маршруты',
      'Connection decisions': 'Решения при подключении',

      // ── dashboard: stats / clients ──
      'Connected clients': 'Подключённые клиенты',
      'Active profiles': 'Активные профили',
      'Total sent': 'Отправлено всего',
      'Total received': 'Принято всего',
      'Connected Clients': 'Подключённые клиенты',
      'No clients connected': 'Нет подключённых клиентов',
      'No matching clients': 'Нет клиентов, соответствующих фильтру',
      'All profiles': 'Все профили',
      'Search clients…': 'Поиск клиентов…',
      'Longest online': 'Дольше всех в сети',
      'Username A–Z': 'Имя А–Я',
      'Username Z–A': 'Имя Я–А',
      'Profile A–Z': 'Профиль А–Я',
      'Most traffic': 'Больше всего трафика',
      'Most drops': 'Больше всего потерь',
      '25 rows': '25 строк',
      '50 rows': '50 строк',
      '100 rows': '100 строк',
      'Previous': 'Назад',
      'Next': 'Далее',
      'Refresh': 'Обновить',
      'Profile': 'Профиль',
      'IP Address': 'IP-адрес',
      'Uptime': 'Время в сети',
      '↑ Sent': '↑ Отпр.',
      '↓ Recv': '↓ Прин.',
      'Default': 'По умолчанию',
      'Bandwidth': 'Лимит скорости',
      'Actions': 'Действия',
      'Set bandwidth': 'Задать полосу',
      'Kick': 'Отключить',
      'Set Bandwidth': 'Ограничение полосы',
      'Limit (Mbps) — 0 = unlimited': 'Лимит (Мбит/с) — 0 = без лимита',
      'Limit (Mbps) — 0 = inherit group or unlimited': 'Лимит (Мбит/с) — 0 = из группы или без лимита',
      'Apply': 'Применить',
      'Cancel': 'Отмена',
      'clients': 'клиентов',

      // ── users ──
      'Add User': 'Добавить пользователя',
      'No users configured': 'Пользователи не настроены',
      'No matching users': 'Нет пользователей, соответствующих фильтру',
      'Search users…': 'Поиск пользователей…',
      'All statuses': 'Все статусы',
      'Online': 'В сети',
      'Offline': 'Не в сети',
      'Account disabled': 'Отключён',
      'Active sessions: {}': 'Активных сессий: {}',
      '● Online': '● В сети',
      '○ Offline': '○ Не в сети',
      'Online first': 'Сначала в сети',
      'Most data used': 'Больше всего трафика',
      'Recently seen': 'Недавно активные',
      'Group A–Z': 'Группа А–Я',
      'Status': 'Состояние',
      'On': 'Включено',
      'Available': 'Доступен',
      'Off': 'Выключено',
      'Static IP': 'Статический IP',
      'Group': 'Группа',
      'Profiles': 'Профили',
      'Max Sessions': 'Макс. сессий',
      'Unlimited': 'Без лимита',
      'all': 'все',
      'Enable': 'Включить',
      'Disable': 'Отключить',
      'Share / QR': 'Поделиться / QR',
      'Edit': 'Изменить',
      'Delete': 'Удалить',
      'Confirm': 'Подтвердить',
      // Titles and buttons of the shared confirm dialog (layout.html). Bound with x-text,
      // so the DOM walker cannot reach them — they go through qeliT() inside qeliConfirm().
      // 'Rotate', 'Kick' and 'Unblock ALL …' are deliberately NOT repeated here — the
      // dictionary already defines them further down, and a duplicate key is silently won
      // by the LAST literal, so a second copy here would be dead weight at best (and, for
      // 'Rotate', a different wording that never appears).
      'Remove': 'Удалить',
      'Restore': 'Восстановить',
      'Set up': 'Настроить',
      'Exact': 'Точное',
      'Restore as overlay': 'Восстановить наложением',
      'Unblock all': 'Разблокировать все',
      'Remove profile': 'Удалить профиль',
      'Kick client': 'Отключить клиента',
      'Delete client profile': 'Удалить клиентский профиль',
      'Rotate identity key': 'Перевыпустить ключ идентичности',
      'Restore /etc/qeli': 'Восстановить /etc/qeli',
      'Restore exactly': 'Точное восстановление',
      'Set up and restart': 'Настроить и перезапустить',
      'Checking…': 'Проверка…',
      // Dialog bodies. The template is the key; `{}` is filled by qeliTf() AFTER lookup,
      // because a composed sentence ("Delete user \"bob\"?") matches nothing.
      'Delete user "{}"?': 'Удалить пользователя «{}»?',
      'Disable "{}"?': 'Отключить «{}»?',
      'Delete group "{}"?': 'Удалить группу «{}»?',
      'Delete client profile "{}"?': 'Удалить клиентский профиль «{}»?',
      'Remove profile "{}"?': 'Удалить профиль «{}»?',
      'Rotate the identity key for "{}"?': 'Перевыпустить ключ идентичности для «{}»?',
      'Restore /etc/qeli from "{}"?': 'Восстановить /etc/qeli из «{}»?',
      'Kick "{}" from "{}"?': 'Отключить «{}» от «{}»?',
      'Set up the "{}" server ({}) and restart now?': 'Настроить сервер «{}» ({}) и перезапустить сейчас?',
      '{} server is live': '{}: сервер работает',
      '{} profile saved; restart unconfirmed': 'Профиль {} сохранён; перезапуск не подтверждён',
      'Applied — server still coming up': 'Применено — сервер ещё запускается',
      'The profile was saved, but the panel could not confirm that the restarted server came back. Check `systemctl status qeli` before sharing the endpoint.':
        'Профиль сохранён, но панель не смогла подтвердить запуск сервера после перезапуска. Перед публикацией адреса проверьте `systemctl status qeli`.',
      'No free default profile slot remains (ports 4443–4698, vpn0–vpn255, or 10.8.0.0/16 are already in use). Change an existing profile manually first.':
        'Не осталось свободного стандартного слота профиля (порты 4443–4698, vpn0–vpn255 или 10.8.0.0/16 уже заняты). Сначала вручную измените существующий профиль.',
      '{} {} selected user(s)?': '{}: выбранных пользователей — {}?',
      'This cannot be undone.': 'Это действие необратимо.',
      'Active sessions will be kicked.': 'Активные сессии будут разорваны.',
      'It is disconnected first.': 'Профиль сначала будет отключён.',
      // Toast error prefixes. These predate the dialog work and were never translated —
      // surfaced by the coverage check, so fixed here rather than left as known-English
      // text. The trailing space is part of the key: the reason is appended to it.
      'Failed to load config: ': 'Не удалось загрузить конфиг: ',
      'New profile defaults were not loaded. Reload before adding a profile.':
        'Шаблон нового профиля не загружен. Обновите конфигурацию перед добавлением профиля.',
      'Failed to load users: ': 'Не удалось загрузить пользователей: ',
      'Network error: ': 'Сетевая ошибка: ',
      'Restart failed: ': 'Не удалось перезапустить: ',
      'restore failed: ': 'восстановление не удалось: ',
      'Save failed: ': 'Не удалось сохранить: ',
      'Test failed: ': 'Проверка не удалась: ',
      'Quick start failed: ': 'Быстрый старт не удался: ',
      'Users referencing it will fall back to their own values.':
        'Пользователи, ссылающиеся на неё, вернутся к собственным значениям.',
      'This creates the profile with new credentials and brings the server up.':
        'Профиль будет создан с новыми учётными данными, сервер — поднят.',
      'Inner IP mode': 'Режим IP внутри туннеля',
      'Auto (dual-stack when native IPv6 and its firewall are available)':
        'Авто (dual-stack при наличии нативного IPv6 и IPv6-файрвола)',
      'IPv4 only': 'Только IPv4',
      'IPv4 + IPv6': 'IPv4 + IPv6',
      'Dual-stack (IPv4 + IPv6)': 'Двойной стек (IPv4 + IPv6)',
      'IPv6 only': 'Только IPv6',
      'Auto is resolved once and stored; relaunching an existing profile preserves its current mode.':
        'Автоматический режим определяется один раз и сохраняется; повторный запуск существующего профиля сохраняет его текущий режим.',
      'For a new profile, Auto selects dual-stack when native IPv6 and its firewall are available. For an existing profile, Auto preserves the current IP mode.':
        'Для нового профиля «Авто» выбирает двойной стек при наличии нативного IPv6 и IPv6-файрвола. Для существующего профиля «Авто» сохраняет текущий IP-режим.',
      'Inner IP mode: ': 'Режим IP внутри туннеля: ',
      'Address families carried inside the tunnel; independent of the outer listener address.':
        'Семейства адресов внутри туннеля; не зависят от адреса внешнего listener.',
      'IPv4 gateway (server address)': 'IPv4-шлюз (адрес сервера)',
      'IPv4 address of this server inside the VPN': 'IPv4-адрес этого сервера внутри VPN',
      'IPv6 gateway (server address)': 'IPv6-шлюз (адрес сервера)',
      'IPv6 address of this server inside the VPN allocation prefix':
        'IPv6-адрес этого сервера внутри префикса адресов VPN',
      'IPv6 allocation prefix (CIDR)': 'Префикс распределения IPv6 (CIDR)',
      'Unique per profile; /64 is recommended. Must contain the IPv6 gateway.':
        'Должен быть уникальным для профиля; рекомендуется /64. Обязан содержать IPv6-шлюз.',
      'Excluded IPv6 addresses': 'Исключённые IPv6-адреса',
      'IPv6 addresses inside the allocation prefix that will never be assigned':
        'IPv6-адреса внутри префикса, которые никогда не будут выдаваться',
      'Static IPv6 reservations': 'Статические резервации IPv6',
      'Always assign a specific IPv6 address to a username':
        'Всегда назначать пользователю определённый IPv6-адрес',
      'IPv6 forwarding / NAT66': 'Маршрутизация IPv6 / NAT66',
      'off blocks IPv6 transit; manual leaves the IPv6 firewall and forwarding to you; route preserves client addresses; nat66 masquerades them':
        'off блокирует IPv6-транзит; manual оставляет IPv6 firewall и forwarding вам; route сохраняет адреса клиентов; nat66 маскарадует их',
      'Manual IPv6 also leaves DNS firewall access and port 53 redirection to you. IPv4 settings are independent.':
        'В ручном режиме IPv6 доступ к DNS через firewall и перенаправление порта 53 также настраиваете вы. Настройки IPv4 независимы.',
      'Upstream IPv6 NDP proxy': 'Внешний IPv6 NDP proxy',
      'NDP source IPv6': 'Исходный адрес IPv6 для NDP',
      'Auto prefers link-local. An explicit address must be assigned to the selected uplink; Qeli pauses NDP if it disappears.':
        'Автовыбор предпочитает локальный адрес канала. Явно заданный адрес должен принадлежать выбранному uplink; при его исчезновении Qeli приостанавливает NDP.',
      'NDP refresh interval (seconds)': 'Период обновления NDP (секунды)',
      '0 disables periodic refresh. Otherwise 10–86400; only active client addresses are announced.':
        '0 отключает периодические объявления. Допустимы значения 10–86400; объявляются только адреса активных клиентов.',
      'Enter 0 or a whole number from 10 to 86400.': 'Введите 0 или целое число от 10 до 86400.',
      'Router flag': 'Флаг Router',
      'Override flag (unsolicited announcements only)': 'Флаг Override (только unsolicited-анонсы)',
      'Expert settings: leave both flags off unless required by your upstream. Override may replace an existing neighbor entry; solicited proxy replies and DAD replies never set it.':
        'Экспертные настройки: оставьте оба флага выключенными, если их не требует вышестоящая сеть. Override может заменить существующую запись соседей; в solicited proxy-ответах и ответах на DAD этот флаг не устанавливается.',
      'Answer only for active client IPv6 addresses and client_subnet prefixes; needed when the provider treats the delegated prefix as on-link':
        'Отвечает только за IPv6-адреса активных клиентов и префиксы client_subnet; нужен, когда провайдер считает делегированный префикс on-link',
      'IPv6 listen address': 'IPv6-адрес прослушивания',
      'Should match the IPv6 VPN gateway': 'Должен совпадать с IPv6-шлюзом VPN',
      'Tunnel addresses': 'Адреса туннеля',
      'Static IPv6': 'Статический IPv6',
      'Address family': 'Семейство адресов',
      'Primary tunnel address': 'Основной адрес туннеля',
      'Allow native IPv4 outside tunnel': 'Разрешён нативный IPv4 вне туннеля',
      'Allow native IPv6 outside tunnel': 'Разрешён нативный IPv6 вне туннеля',
      'Inner IPv6 policy': 'Политика IPv6 внутри туннеля',
      'Tunnel include routes': 'Маршруты через туннель',
      'Comma-separated IPv4/IPv6 CIDRs routed through this tunnel in split mode.':
        'IPv4/IPv6 CIDR через запятую, направляемые в этот туннель в split-режиме.',
      'Tunnel exclude routes': 'Маршруты в обход туннеля',
      'Comma-separated IPv4/IPv6 CIDRs kept on their matching-family physical path.':
        'IPv4/IPv6 CIDR через запятую, оставляемые на физическом пути того же семейства адресов.',
      'IPv6 LAN behind this client': 'IPv6-сеть за этим клиентом',
      "One routed IPv6 CIDR for gateway mode. Configure the same prefix as this user's client_subnet on the server.":
        'Один маршрутизируемый IPv6 CIDR для режима шлюза. Укажите тот же префикс в client_subnet пользователя на сервере.',
      "auto — accept the server's IPv4/dual/IPv6 plan":
        'auto — принимать IPv4/dual/IPv6-план сервера',
      'required — refuse a plan without IPv6': 'required — отклонять план без IPv6',
      'off — refuse IPv6 inside the tunnel': 'off — запрещать IPv6 внутри туннеля',
      'Advanced escape hatches: leave both disabled to block a missing address family fail-closed.':
        'Дополнительные исключения: оставьте оба выключенными, чтобы отсутствующее семейство блокировалось fail-closed.',
      'Allow native IPv4 outside an IPv6-only full tunnel':
        'Разрешить нативный IPv4 вне IPv6-only full-tunnel',
      'Allow native IPv6 outside an IPv4-only full tunnel':
        'Разрешить нативный IPv6 вне IPv4-only full-tunnel',
      'Need MTU, DNS, kill switch, routes or logging? Switch to Raw INI for advanced settings; form-managed and raw-only keys round-trip together.':
        'Нужны MTU, DNS, kill switch, маршруты или журналирование? Переключитесь в Raw INI; поля формы и raw-only ключи сохраняются вместе.',
      'Raw INI accepts the complete client schema, including ipv6, allow_ipv4_leak, allow_ipv6_leak, device_type, dev_attach, routes, DNS, MTU, kill switch and [logging]. See client.conf and the IPv6 guide.':
        'Raw INI принимает полную схему клиента, включая ipv6, allow_ipv4_leak, allow_ipv6_leak, device_type, dev_attach, маршруты, DNS, MTU, kill switch и [logging]. См. client.conf и руководство по IPv6.',
      'This profile already exists. Quick Start will keep its credentials, IP mode and manual settings, enable it and restart the server.':
        'Этот профиль уже существует. Быстрый старт сохранит его учётные данные, IP-режим и ручные настройки, включит его и перезапустит сервер.',
      'This profile already exists. Quick Start will keep its credentials and manual settings, explicitly switch its inner IP mode, enable it and restart the server.':
        'Этот профиль уже существует. Быстрый старт сохранит его учётные данные и ручные настройки, явно изменит режим IP внутри туннеля, включит его и перезапустит сервер.',
      'This profile already exists. Quick Start will keep its credentials and manual settings, enable it and restart the server.':
        'Этот профиль уже существует. Быстрый старт сохранит его учётные данные и ручные настройки, включит его и перезапустит сервер.',
      'Every client of this profile must update its pinned server key, and a restart is needed for it to take effect.':
        'Каждый клиент этого профиля должен обновить запиненный ключ сервера; для применения нужен перезапуск.',
      'Both modes replace files from the archive, including the entire users database. Accounts added after the backup can be lost. The server saves a snapshot first. Restart to apply.':
        'В обоих режимах файлы из архива заменяют текущие, включая всю базу пользователей. Учётные записи, добавленные после создания копии, могут быть потеряны. Сервер сначала сохранит снимок. Для применения нужен перезапуск.',
      'Overlay keeps files absent from the archive. Exact removes them, including nested files, and preserves local operational state and routing hook dependencies.':
        'Наложение сохраняет файлы, которых нет в архиве. Точное восстановление удаляет их, включая вложенные файлы, и сохраняет служебные файлы и зависимости хуков маршрутизации.',
      'Disable user': 'Отключить пользователя',
      'Delete user': 'Удалить пользователя',
      'Delete group': 'Удалить группу',
      'Delete users': 'Удалить пользователей',
      'Enable users': 'Включить пользователей',
      'Disable users': 'Отключить пользователей',
      'New User': 'Новый пользователь',
      'Edit User': 'Изменение пользователя',
      "(enter plaintext — we'll hash it)": '(введите открытым текстом — мы захешируем)',
      '(leave empty to keep current)': '(пусто — оставить текущий)',
      'New Password': 'Новый пароль',
      'Hash': 'Хешировать',
      'Password hashed with argon2id': 'Пароль захеширован argon2id',
      'Static IPv4': 'Статический IPv4',
      'IP reservations by profile': 'Резерв IP по профилям',
      'User settings sections': 'Разделы настроек пользователя',
      'General': 'Основное',
      'IP reservations': 'Резерв IP',
      'Reload reservations': 'Обновить',
      "These addresses are saved in the selected profiles' IP pools. Empty fields use dynamic assignment unless a legacy account address is set.": 'Адреса сохраняются в пулах выбранных профилей. Пустое поле означает динамическую выдачу, если не задан прежний адрес аккаунта.',
      'Loading reservations…': 'Загрузка адресов…',
      'Reload reservations to read the current profile configuration.': 'Нажмите «Обновить», чтобы загрузить адреса из конфигурации профилей.',
      "Add IP reservations in the user's editor after creating the account.": 'После создания учётной записи можно зарезервировать IP-адреса в карточке пользователя.',
      'No profiles available for this user.': 'Нет доступных профилей для этого пользователя.',
      'Profile not allowed': 'Нет доступа к профилю',
      'Dynamic IP': 'Динамический IP',
      'Not enabled': 'Не включён',
      'Save reservations': 'Сохранить',
      'Save user IP reservations': 'Сохранение зарезервированных IP-адресов пользователя',
      'Changes take effect after a server restart.': 'Изменения вступят в силу после перезапуска сервера.',
      'New addresses are assigned on the next connection.': 'Новые адреса будут выданы при следующем подключении.',
      'IP addresses saved. New addresses are assigned on the next connection.': 'IP-адреса сохранены. Новые адреса будут выданы при следующем подключении.',
      'IP reservation changes were written, but durable storage could not be confirmed.': 'Изменения IP-адресов записаны, но сервер не подтвердил их сохранность на диске.',
      'Reservations saved. Running pools were updated. The remaining changes require a restart.': 'IP-адреса сохранены. Действующие пулы обновлены. Для остальных изменений нужен перезапуск.',
      'The VPN worker is busy. Retry saving the reserved addresses.': 'Воркер VPN занят. Повторите сохранение адресов.',
      'Reservations saved. Restart the server to apply.': 'IP-адреса сохранены. Чтобы применить изменения, перезапустите сервер.',
      'Discard unsaved reservation changes?': 'Отменить несохранённые изменения IP-адресов?',
      'No reservation changes were needed.': 'Эти IP-адреса уже сохранены.',
      'Save was not confirmed. Reload the addresses to check the result.': 'Сервер не подтвердил сохранение. Нажмите «Обновить», чтобы проверить адреса.',
      'Profile revision unavailable. Reload before connecting.': 'Ревизия профиля недоступна. Обновите список перед подключением.',
      'The client profile changed. Reload and review it before connecting.': 'Профиль клиента изменился. Обновите список и проверьте настройки перед подключением.',
      'Connect full tunnel': 'Подключить полный туннель',
      'Token revision unavailable. Reload the list before continuing.': 'Ревизия токена недоступна. Обновите список перед продолжением.',
      'The API token changed or was removed. Reload the token list before retrying.': 'Токен API изменён или удалён. Обновите список перед повтором.',
      'Panel online; VPN worker unavailable': 'Панель доступна, VPN-воркер недоступен',
      'Restore may be partially applied. Check the current files before retrying or restarting.': 'Восстановление могло примениться частично. Проверьте текущие файлы перед повтором или перезапуском.',
      'Copy snapshot path': 'Скопировать путь к снимку',
      'Discard unsaved lockout policy changes and reload the current settings?': 'Отменить несохранённые изменения политики блокировок и перечитать настройки?',
      'JavaScript is required to sign in to the panel.': 'Для входа в панель нужен JavaScript.',
      'Save or discard the reservation changes separately first.': 'Сначала сохраните или отмените изменения на вкладке «Резерв IP».',
      'Networks and routes': 'Сети и маршруты',
      'One reservation per user in this profile. Set IPv4, IPv6 or both; empty fields use dynamic assignment unless a legacy account address is set.': 'Одна резервация на пользователя в этом профиле. Укажите IPv4, IPv6 или оба. Пустые поля означают динамическую выдачу, если не задан прежний адрес аккаунта.',
      'Remove reservation': 'Удалить резервацию',
      'Add reservation': 'Добавить резервацию',
      'Enter at least one IP address.': 'Укажите хотя бы один IP-адрес.',
      'Use a valid username without an existing reservation.': 'Укажите корректный логин, для которого ещё нет резервации.',
      'Add or cancel the new reservation before saving configuration.': 'Добавьте или отмените новую резервацию перед сохранением конфигурации.',
      'Finish or cancel the reservation draft in its profile first.': 'Сначала добавьте или отмените черновик резервации в его профиле.',
      '0 = from group': '0 = из группы',
      'IP addresses are optional.': 'IP-адреса необязательны.',
      'Optional': 'Необязательно',
    '0 = inherit group or unlimited': '0 = из группы или без лимита',
      'Bandwidth limit (Mbps)': 'Лимит полосы (Мбит/с)',
      'Burst (Mbps)': 'Burst (Мбит/с)',
      '0 = unlimited': '0 = без лимита',
      '0 = same as limit': '0 = как лимит',
      '(optional)': '(необязательно)',
      'Max simultaneous sessions': 'Макс. одновременных сессий',
      'Allowed profiles': 'Разрешённые профили',
      '(interfaces; none checked = all)': '(интерфейсы; ничего не отмечено = все)',
      'no profiles configured': 'нет настроенных профилей',
      'Allowed networks': 'Разрешённые сети',
      '(CIDR allow-list; empty = unrestricted)': '(белый список CIDR; пусто = без ограничений)',
      '+ Add network': '+ Добавить сеть',
      'Per-user routes': 'Маршруты пользователя',
      "(overrides the profile's pushed routes)": '(переопределяет проброшенные маршруты профиля)',
      '+ Add route': '+ Добавить маршрут',
      'Create User': 'Создать пользователя',
      'Save Changes': 'Сохранить',
      'Group templates': 'Шаблоны групп',
      '— defaults a user inherits unless it overrides them': '— значения по умолчанию, которые наследует пользователь, если не переопределит',
      'Add Group': 'Добавить группу',
      'No groups defined': 'Группы не заданы',
      'Bandwidth limit': 'Лимит полосы',
      'Max sessions': 'Макс. сессий',
      'New Group': 'Новая группа',
      'Group name': 'Название группы',
      '(blank = unset)': '(пусто = не задано)',
      'Allowed networks (CIDR)': 'Разрешённые сети (CIDR)',
      'Save Group': 'Сохранить группу',
      'Share connection (QR)': 'Ссылка подключения (QR)',
      'This only builds a connection link/QR for an': 'Это лишь создаёт ссылку/QR подключения для',
      'existing': 'существующего',
      'user — it does': 'пользователя — это',
      'NOT': 'НЕ',
      'change the password. The server keeps only the password hash, so you re-enter the user\'s':
        'меняет пароль. Сервер хранит только хеш пароля, поэтому вы один раз вводите',
      'current': 'текущий',
      'password once to embed it into the': 'пароль пользователя, чтобы вшить его в',
      'link.': 'ссылку.',
      'Public host': 'Публичный хост',
      "User's current password": 'Текущий пароль пользователя',
      '(does NOT change it — embedded into the link only)': '(НЕ меняет его — только вшивается в ссылку)',
      'Label': 'Метка',
      '(optional, shown in the app)': '(необязательно, показывается в приложении)',
      'qeli:// link': 'ссылка qeli://',
      'Scan the QR with the qeli app, or paste the link to import the profile.':
        'Отсканируйте QR в приложении qeli или вставьте ссылку, чтобы импортировать профиль.',
      'Generate QR': 'Сгенерировать QR',
      'QR code unavailable. Paste the link into the Qeli app to import the profile.':
        'QR-код недоступен. Вставьте ссылку в приложение Qeli, чтобы импортировать профиль.',
      'Select profile': 'Выберите профиль',
      'Generate link': 'Создать ссылку',
      'No allowed profiles are configured for this user.': 'Для этого пользователя нет доступных профилей.',
      'This profile is disabled. Enable it and restart the VPN worker before using the link.':
        'Профиль отключён. Включите его и перезапустите VPN-воркер перед использованием ссылки.',
      'New password for future connections': 'Новый пароль для следующих подключений',
      'VPN worker is unavailable. Try again when it is running.':
        'VPN-воркер недоступен. Повторите запрос после его запуска.',
      'auth.users_file has changed. Restart the VPN worker to apply the new users file.':
        'Путь auth.users_file изменился. Перезапустите VPN-воркер, чтобы он прочитал новый файл пользователей.',
      'Automatic copying failed. Copy the selected link manually.':
        'Не удалось скопировать автоматически. Скопируйте выделенную ссылку вручную.',
      'No recoverable password for this user. Reset to issue a new config. The previous password will stop working for new connections.':
        'Пароль пользователя нельзя восстановить. Сбросьте его, чтобы выдать новую конфигурацию. При новых подключениях прежний пароль перестанет действовать.',
      '(plaintext)': '(открытым текстом)',
      'Issues a connection link/QR for an': 'Создаёт ссылку/QR подключения для',
      'user from the password stored on the server —': 'пользователя из сохранённого на сервере пароля —',
      'no password entry needed': 'ввод пароля не нужен',
      ', and it does': ', и это',
      'change the password.': 'меняет пароль.',
      'Reset password & issue config': 'Сбросить пароль и выдать конфиг',
      'Resetting password…': 'Сбрасываем пароль…',
      'No stored password for this user — reset to issue a config?': 'Для этого пользователя нет сохранённого пароля — сбросить, чтобы выдать конфиг?',
      'Password was reset.': 'Пароль сброшен.',
      'New password:': 'Новый пароль:',
      "— the user's previous config no longer works.": '— прежний конфиг пользователя больше не работает.',

      // ── config: toolbar / common ──
      'Form': 'Форма',
      'Raw INI': 'Сырой INI',
      'Unsaved changes': 'Несохранённые изменения',
      'Reload': 'Перезагрузить',
      'History': 'История',
      'Configuration editor view': 'Режим редактора конфигурации',
      'Toggle navigation': 'Открыть или закрыть навигацию',
      'Self-reported by the client, not verified by the server': 'Сообщено клиентом и не проверено сервером',
      'Planned — has no effect yet': 'Запланировано — пока не действует',
      'Restore a private snapshot created before a panel save': 'Восстановить приватный снимок, созданный перед сохранением панели',
      'Configuration history': 'История конфигурации',
      'Private snapshots created before panel writes; newest ten are retained.':
        'Приватные снимки создаются перед записью из панели; сохраняются десять последних.',
      'Loading history…': 'Загрузка истории…',
      'No snapshots yet.': 'Снимков пока нет.',
      'Restoring…': 'Восстановление…',
      'Discard unsaved changes': 'Отбросить несохранённые изменения',
      'Reload the configuration from disk and discard every unsaved edit?':
        'Перечитать конфигурацию с диска и отбросить все несохранённые изменения?',
      'Discard and reload': 'Отбросить и перечитать',
      'Switching between the structured and raw editors reloads the configuration from disk. Discard the unsaved edits?':
        'Переключение между структурированным и сырым редакторами перечитывает конфигурацию с диска. Отбросить несохранённые правки?',
      'Discard and switch': 'Отбросить и переключить',
      'Review configuration changes': 'Проверка изменений конфигурации',
      'Review raw configuration changes': 'Проверка изменений сырой конфигурации',
      '… and {} more': '… и ещё {}',
      '{} setting(s) will change:\n\n{}{}\n\nA private rollback snapshot will be created before the write.':
        'Будет изменено настроек: {}.\n\n{}{}\n\nПеред записью будет создан приватный снимок для отката.',
      'line {}': 'строка {}',
      '{} line(s) differ:\n\n{}{}\n\nA private rollback snapshot will be created before the write.':
        'Отличаются строки: {}.\n\n{}{}\n\nПеред записью будет создан приватный снимок для отката.',
      'Save raw config': 'Сохранить сырой конфиг',
      'Failed to load history': 'Не удалось загрузить историю',
      'Unknown time': 'Время неизвестно',
      'Restore configuration snapshot': 'Восстановление снимка конфигурации',
      'Restore the snapshot from {}?\n\nThe current config will be snapshotted first. Compatible changes are applied without restarting.':
        'Восстановить снимок от {}?\n\nСначала будет сохранён снимок текущей конфигурации. Совместимые изменения применятся без перезапуска.',
      'Restore snapshot': 'Восстановить снимок',
      'Restore failed': 'Не удалось восстановить',
      'Snapshot restored': 'Снимок восстановлен',
      'The server configuration changed after this page was loaded. Reload and review the newer version before saving.':
        'Конфигурация сервера изменилась после загрузки страницы. Перечитайте и проверьте новую версию перед сохранением.',
      'The server configuration changed on disk while this save was being prepared. Nothing was written; reload and review the newer version.':
        'Конфигурация сервера изменилась на диске во время подготовки сохранения. Ничего не записано; перечитайте и проверьте новую версию.',
      'Configuration snapshot restored — restart to apply it.':
        'Снимок конфигурации восстановлен — перезапустите сервер для применения.',
      'Existing profile enabled; credentials and manual settings preserved.':
        'Существующий профиль включён; реквизиты и ручные настройки сохранены.',
      'Quick Start profile created.': 'Профиль Quick Start создан.',
      'Save to Disk': 'Сохранить на диск',
      'Apply & Restart': 'Применить и перезапустить',
      'Restart server': 'Перезапустить сервер',
      'Restarting…': 'Перезапуск…',
      'writes the config (applied on next restart).': 'записывает конфиг (применится при следующем перезапуске).',
      'saves and restarts the server now so changes go live immediately.':
        'сохраняет и перезапускает сервер сейчас, чтобы изменения вступили в силу немедленно.',
      // config action buttons — tooltips + inline help (3-button layout)
      'Reload the config from disk (discards unsaved edits)':
        'Перечитать конфиг с диска (несохранённые правки отбрасываются)',
      'Save changes and confirm any required restart': 'Сохранить изменения и при необходимости подтвердить перезапуск',
      'Restart the server and disconnect active VPN sessions': 'Перезапустить сервер и завершить активные VPN-подключения',
      'Saving applies compatible changes immediately. If other changes require a restart, the panel asks before disconnecting active sessions.': 'Совместимые изменения применяются при сохранении. Если другим настройкам нужен перезапуск, панель запросит подтверждение перед отключением активных сессий.',
      'Restarting the server disconnects active VPN sessions. Continue?': 'При перезапуске сервера активные VPN-подключения оборвутся. Продолжить?',
      'Global': 'Общие',
      'Settings': 'Настройки',
      'General settings': 'Общие настройки',
      'Configuration sections': 'Разделы конфигурации',
      'profile name': 'имя профиля',
      'Enabled': 'Включён',
      'Disabled': 'Выключен',
      'Remove Profile': 'Удалить профиль',

      // ── config: section headers ──
      'Authentication': 'Аутентификация',
      'Web UI': 'Веб-интерфейс',
      'Logging': 'Логирование',
      'Server identity keys': 'Ключи идентичности сервера',
      'Listen endpoint': 'Адрес прослушивания',
      'Public key': 'Публичный ключ',
      'Copy address': 'Копировать адрес',
      'Copy key': 'Копировать ключ',
      'Transport, Bind & Identity': 'Транспорт, привязка и идентичность',
      'TUN/TAP Interface': 'Интерфейс TUN/TAP',
      'IP Address Pool': 'Пул IP-адресов',
      'Routing': 'Маршрутизация',
      'DNS Proxy': 'DNS-прокси',
      'DHCP Server': 'DHCP-сервер',
      '(for a local server-side TAP segment)': '(для локального серверного сегмента TAP)',
      'Traffic Obfuscation': 'Обфускация трафика',
      'Performance': 'Производительность',
      'Wire Mode': 'Режим канала',
      'TLS Masking': 'TLS-маскировка',
      'Connection Limits': 'Лимиты подключений',
      'datetime — 2026-07-18 18:10:03.259 (local)': 'datetime — 2026-07-18 18:10:03.259 (локальное)',
      'epoch — 1782000603.259 (unix)': 'epoch — 1782000603.259 (unix)',
      'json (structured)': 'json (структурированный)',
      'none — journald/syslog stamps it already': 'none — journald/syslog уже добавляет время',
      'plain (human-readable)': 'plain (для чтения человеком)',
      'rfc3339 — 2026-07-18T18:10:03.259Z (UTC)': 'rfc3339 — 2026-07-18T18:10:03.259Z (UTC)',
      'time — 18:10:03.259 (no date)': 'time — 18:10:03.259 (без даты)',
      'TCP Settings': 'Настройки TCP',
      'TUN Buffer': 'Буфер TUN',
      'Brute-force Protection': 'Защита от брутфорса',

      // ── config: auth ──
      'Users file': 'Файл пользователей',
      'Path to the users file (INI). Users from this file take precedence over inline users with the same name.': 'Путь к файлу пользователей (INI). При совпадении имён приоритет имеют пользователи из этого файла.',
      'Require pinned server key': 'Требовать пиннинг ключа сервера',
      "Reject clients that have not pinned this server's public key; also hides the key from scanners. Use":
        'Отклонять клиентов, не запиннивших публичный ключ сервера; также скрывает ключ от сканеров. Используйте',
      '(or the Dashboard) to get the key for clients.': '(или Панель), чтобы получить ключ для клиентов.',
      'Binding session keys to the server identity is disabled (auth.bind_static_to_session). Session protection is reduced. Review this setting in the INI editor.': 'Привязка сессионных ключей к идентичности сервера отключена (auth.bind_static_to_session). Защита сессии снижена. Проверьте этот параметр в редакторе INI.',
      'off': 'выкл',
      'Max attempts': 'Макс. попыток',
      'Failed logins before lockout': 'Неудачных входов до блокировки',
      'Window (seconds)': 'Окно (сек)',
      'Time window for counting failures': 'Окно времени для подсчёта неудач',
      'Lockout duration (seconds)': 'Длительность блокировки (сек)',
      'How long to block after exceeding limit': 'Насколько блокировать после превышения лимита',
      'Brute-force protection — VPN authentication': 'Защита от брутфорса — аутентификация VPN',
      'Locks out source IPs after repeated failed VPN logins. Independent of the web-panel login policy (set in the Web UI card below).':
        'Блокирует IP-адреса источников после повторных неудачных входов в VPN. Независимо от политики входа в веб-панель (задаётся в карточке «Веб-интерфейс» ниже).',
      'Enable VPN-auth lockout': 'Включить блокировку VPN-аутентификации',
      'Off = no rate-limiting on VPN authentication (e.g. behind an external limiter).':
        'Выкл = без ограничения частоты VPN-аутентификации (например, за внешним лимитером).',
      'Brute-force protection — panel login': 'Защита от брутфорса — вход в панель',
      'Locks out source IPs after repeated failed admin logins to this panel. Separate from the VPN-auth policy (Authentication card).':
        'Блокирует IP-адреса источников после повторных неудачных входов админа в эту панель. Отдельно от политики VPN-аутентификации (карточка «Аутентификация»).',
      'Enable panel-login lockout': 'Включить блокировку входа в панель',
      'Off = no rate-limiting on panel logins (only safe on a trusted / loopback bind).':
        'Выкл = без ограничения частоты входов в панель (безопасно только на доверенном / loopback-бинде).',

      // ── config: web ──
      'Enable Web UI': 'Включить веб-интерфейс',
      'HTTP management interface': 'HTTP-интерфейс управления',
      'Bind address': 'Адрес привязки',
      'Interface to listen on (0.0.0.0 = all)': 'Интерфейс для прослушивания (0.0.0.0 = все)',
      'Port': 'Порт',
      'HTTP port for Web UI': 'HTTP-порт веб-интерфейса',
      'Admin username': 'Имя администратора',
      'Username for Basic Auth': 'Имя пользователя для Basic Auth',
      'Admin password hash': 'Хеш пароля администратора',
      'argon2id hash — empty = no authentication (dangerous!)': 'argon2id-хеш — пусто = без аутентификации (опасно!)',
      'Secure session cookie': 'Secure-кука сессии',
      'Add the': 'Добавляет атрибут',
      'Secure': 'Secure',
      'attribute — auto-on when Native HTTPS is enabled; enable manually only behind a TLS reverse proxy. Leave OFF for plain-HTTP localhost / SSH-tunnel access, or a Secure cookie locks you out.':
        '— включается автоматически при встроенном HTTPS; вручную включайте только за TLS-реверс-прокси. Оставьте ВЫКЛ для plain-HTTP localhost / доступа по SSH-туннелю, иначе Secure-кука вас заблокирует.',
      'Set admin password': 'Задать пароль администратора',
      'Enter a plaintext password to hash (argon2id) into the field above.': 'Введите пароль открытым текстом, чтобы захешировать (argon2id) в поле выше.',
      'Required': 'Обязательно',
      'for a non-loopback bind — without it the panel refuses to start.': 'для не-loopback привязки — без него панель не запустится.',
      'Hash & set': 'Хешировать и задать',
      'Password hashed and set above — Save to apply.': 'Пароль захеширован и подставлен выше — сохраните, чтобы применить.',
      'Native HTTPS (TLS)': 'Встроенный HTTPS (TLS)',
      'for public bind': 'для публичной привязки',
      'Serve the panel over HTTPS directly (rustls) so it can be exposed on a public IP without a reverse proxy. Empty cert/key = auto self-signed (browser warns once; traffic encrypted). Auto-enables the Secure cookie.':
        'Отдавать панель по HTTPS напрямую (rustls), чтобы публиковать на внешнем IP без реверс-прокси. Пустые cert/key = авто self-signed (браузер предупредит один раз; трафик шифруется). Автоматически включает Secure-куку.',
      'TLS certificate (PEM)': 'TLS-сертификат (PEM)',
      'Path to cert chain. Empty = auto self-signed at /etc/qeli/web-tls-cert.pem': 'Путь к цепочке сертификатов. Пусто = авто self-signed в /etc/qeli/web-tls-cert.pem',
      '(empty = self-signed)': '(пусто = self-signed)',
      'TLS private key (PEM)': 'Закрытый ключ TLS (PEM)',
      'Path to private key. Empty = auto self-signed': 'Путь к закрытому ключу. Пусто = авто self-signed',
      'Source-IP allowlist': 'Белый список IP',
      'CIDRs or bare IPs allowed to reach the panel; empty = any source. Strongest barrier for a public bind (e.g. 203.0.113.4, 10.0.0.0/8).':
        'CIDR или отдельные IP, которым разрешён доступ к панели; пусто = любой источник. Самый сильный барьер для публичной привязки (напр. 203.0.113.4, 10.0.0.0/8).',
      '+ Add IP / CIDR': '+ Добавить IP / CIDR',
      'Public host for share links': 'Публичный хост для ссылок',
      "The server's reachable address (host or host:port). Pre-fills the Share/QR dialog so you don't retype it each time — it's still editable there. Also accepted as a CSRF origin.":
        'Доступный адрес сервера (host или host:port). Предзаполняет диалог Share/QR, чтобы не вводить каждый раз — там его всё равно можно изменить. Также принимается как CSRF-origin.',
      'Pool': 'Пул',
      'Obfuscation': 'Обфускация',

      // ── config: logging ──
      'Log level': 'Уровень журнала',
      'Minimum severity level to record': 'Минимальный уровень для записи',
      'error — only errors': 'error — только ошибки',
      'warn — errors and warnings': 'warn — ошибки и предупреждения',
      'info — standard (recommended)': 'info — стандартно (рекомендуется)',
      'debug — verbose': 'debug — подробно',
      'trace — very verbose': 'trace — очень подробно',
      'Log format': 'Формат логов',
      'Output format for log lines': 'Формат строк лога',
      'Log file path': 'Путь к файлу логов',
      'Leave empty to use stderr / journald. Files rotate at 10 MiB with 3 archives.': 'Пусто — stderr / journald. Файлы ротируются при 10 МиБ с тремя архивами.',

      // ── config: identity ──
      'Each profile has its own public key. Use the corresponding key in the client profile to verify the server identity.': 'У каждого профиля свой публичный ключ. Для проверки подлинности сервера используйте соответствующий ключ в клиентском профиле.',
      'Loading keys…': 'Загрузка ключей…',
      'No profiles yet.': 'Профилей пока нет.',
      'Rotate': 'Ротация',

      // ── config: bind ──
      'Protocol': 'Протокол',
      'TCP — reliable, easier to route. UDP — lower latency, better for mobile.': 'TCP — надёжно, проще маршрутизировать. UDP — меньше задержка, лучше для мобильных.',
      'Listen address': 'Адрес прослушивания',
      '0.0.0.0 listens on all interfaces': '0.0.0.0 — слушать на всех интерфейсах',
      'Port 443 blends with HTTPS traffic': 'Порт 443 сливается с HTTPS-трафиком',
      'Identity key path': 'Путь к ключу идентичности',
      'Per-profile server identity (private key). Empty = default /etc/qeli/identity/<name>.key': 'Идентичность сервера на профиль (закрытый ключ). Пусто = по умолчанию /etc/qeli/identity/<name>.key',

      // ── config: tun ──
      'Device type': 'Тип устройства',
      'TUN — IP-level (L3, the usual choice). TAP — local Ethernet framing for IPv4/IPv6 and ARP/NDP. The qeli wire remains L3; TAP is not a transparent Ethernet bridge and does not carry VLAN/STP/LLDP or arbitrary EtherTypes.': 'TUN — уровень IP (L3, обычный выбор). TAP — локальные Ethernet-кадры для IPv4/IPv6 и ARP/NDP. Транспорт qeli остаётся L3; TAP не является прозрачным Ethernet-мостом и не переносит VLAN/STP/LLDP или произвольные EtherType.',
      'TUN (IP)': 'TUN (IP)',
      'TAP (IP over Ethernet)': 'TAP (IP через Ethernet)',
      'Interface name': 'Имя интерфейса',
      'Name of the OS network interface': 'Имя сетевого интерфейса ОС',
      'Max packet size. 1400–1480 avoids fragmentation with encapsulation overhead.': 'Макс. размер пакета. 1400–1480 избегает фрагментации с учётом инкапсуляции.',
      'Gateway IP (server address)': 'Шлюз (адрес сервера)',
      'IP of this server on the VPN network': 'IP этого сервера в VPN-сети',
      'TX queue length': 'Длина очереди TX',
      'Kernel transmit queue size. Higher = more buffering.': 'Размер очереди передачи в ядре. Больше = больше буферизации.',
      'TUN queues (multi-queue)': 'Очереди TUN (multi-queue)',
      'IFF_MULTI_QUEUE: 0 = auto (CPU count), 1 = single queue, up to 256 explicitly.':
        'IFF_MULTI_QUEUE: 0 = автоматически (по числу CPU), 1 = одна очередь, явное значение — до 256.',
      'IFF_MULTI_QUEUE: 0 = auto (CPU count) so the kernel RSS-spreads packets across cores. 1 = single queue.':
        'IFF_MULTI_QUEUE: 0 = авто (число CPU), ядро RSS-распределяет пакеты по ядрам. 1 = одна очередь.',

      // ── config: pool ──
      'VPN subnet (CIDR)': 'Подсеть VPN (CIDR)',
      'Single source for the server and client prefix, address pool, and DHCP. Must contain the gateway IP; /16 means 255.255.0.0.': 'Единый источник префикса сервера и клиентов, пула адресов и DHCP. Должна содержать IP шлюза; /16 означает 255.255.0.0.',
      'Lease time (seconds)': 'Время аренды (сек)',
      'How long an IP is reserved for a user': 'Сколько IP зарезервирован за пользователем',
      'Excluded IPs': 'Исключённые IP',
      'IPs that will never be assigned to clients (e.g. gateway, reserved hosts)': 'IP, которые никогда не выдаются клиентам (напр. шлюз, зарезервированные узлы)',
      '+ Add excluded IP': '+ Добавить исключённый IP',
      '+ Add excluded IPv6': '+ Добавить исключённый IPv6',
      'Static reservations': 'Статические резервации',
      'Always assign a specific IP to a specific username': 'Всегда выдавать конкретный IP конкретному пользователю',
      '+ Add reservation': '+ Добавить резервацию',
      '+ Add IPv6 reservation': '+ Добавить IPv6-резервацию',

      // ── config: routing ──
      'Client-to-client routing': 'Маршрутизация клиент-клиент',
      'Allow direct connections between consenting peers': 'Разрешить прямую связь между клиентами, включившими её',
      'Both clients must opt in. Direct traffic is encrypted but uses its own format without server tunnel masking. The server does not count direct bytes.': 'Оба клиента должны дать согласие. Прямой трафик шифруется и использует собственный формат без маскировки серверного туннеля. Сервер не учитывает прямые байты.',
      'Disable direct peer connections': 'Запретить прямую связь',
      'When enabled, permitted traffic to other Qeli clients goes through the server.': 'При включении разрешённый обмен с другими клиентами Qeli идёт через сервер.',
      'Direct peers': 'Прямая связь',
      'Configured direct peers': 'Прямая связь в конфигурации',
      'Worker direct peers': 'Прямая связь в воркере',

      'Worker LAN routing': 'LAN-маршрутизация воркера',

      'Configured cipher': 'Шифр в конфиге',

      'Worker cipher': 'Шифр в воркере',

      'UDP observer': 'UDP-наблюдатель',
      'Paths and traffic counters come from the sending client. Pauses expire on worker restart.': 'Путь и счётчики сообщает отправитель. Перезапуск воркера снимает временные запреты.',
      'Last direct-peer refusal': 'Последний отказ в прямой связи',
      'First account': 'Первая учётная запись',
      'Second account': 'Вторая учётная запись',
      'Minutes': 'Минуты',
      'Pause (min)': 'Пауза, мин',
      'Use server': 'Через сервер',
      'Pause direct connection': 'Перевод пары на сервер',
      'Pause pair': 'Перевести пару на сервер',
      'Resume pair': 'Снять запрет для пары',
      'No direct peer grants or invitations': 'Нет прямых разрешений или приглашений',
      'Renewals': 'Продления',
      'Client report age': 'Возраст отчёта',
      'Peer traffic': 'Трафик',
      'Server path bytes': 'В серверный путь',
      'Cipher': 'Шифр',
      'No data': 'Нет данных',
      'Cipher reports differ': 'Отчёты о шифре расходятся',
      'Direct peer pages': 'Страницы прямых подключений',
      'Direct path since': 'Прямой путь с',
      'Announced external address': 'Заявленный внешний адрес',
      'UDP address seen by server': 'UDP-адрес по данным сервера',
      'Renewal pending': 'Ожидается продление',
      'Direct peer status is unavailable': 'Состояние прямой связи недоступно',
      'Client telemetry unavailable': 'Телеметрия клиента недоступна',
      'Waiting for client report': 'Ожидается отчёт клиента',
      'Stale report': 'Отчёт устарел',
      'Server forwarding': 'Пересылка через сервер',
      'Invitation pending': 'Ожидается согласие',
      'Waiting for grant acknowledgement': 'Ожидается подтверждение разрешения',
      'Grant active': 'Разрешение действует',
      'Lease, consent or account policy': 'Адрес, согласие или политика учётной записи',
      'Policy revocation pending': 'Ожидается отзыв разрешений после изменения политики',
      'Direct cipher policy unsupported by client': 'Клиент не поддерживает политику шифрования прямой связи',
      'Incompatible direct ciphers': 'Несовместимые шифры прямой связи',
      'Pair paused': 'Прямая связь пары приостановлена',
      'Proposal rate limit': 'Лимит запросов на согласование',
      'Waiting for LAN invitation slot': 'Ожидание очереди согласования LAN',
      'Recent direct-peer refusals by pair': 'Недавние отказы Direct Peer по парам',
      'sec': 'с',
      'UDP verified': 'UDP проверен',
      'Verified': 'Проверен',
      'Verified; UDP unavailable': 'Проверен; UDP недоступен',
      'Verified; TCP unavailable': 'Проверен; TCP недоступен',
      'Preferred': 'Предпочтительный',
      'Only allowed direct transport': 'Единственный разрешённый транспорт',
      'UDP unavailable': 'UDP недоступен',
      'TCP unavailable': 'TCP недоступен',
      'TCP preferred': 'Приоритет TCP',
      'No verified direct path': 'Прямой путь не подтверждён',
      'TCP only': 'Только TCP',
      'Enter a pause between 1 and 1440 minutes': 'Укажите паузу от 1 до 1440 минут',
      'Allow direct access to IPv4 subnets behind gateways': 'Разрешить прямой доступ к IPv4-подсетям за шлюзами',
      'VPN address only': 'Только VPN-адрес',
      'Direct connection encryption': 'Шифрование прямой связи',
      'The selected cipher applies to direct TCP and UDP after a profile restart. Incompatible peers use the server.': 'Выбранный шифр применяется к прямому TCP и UDP после перезапуска профиля. При несовместимости трафик идёт через сервер.',
      'Allow connected clients to communicate with each other': 'Разрешить подключённым клиентам общаться между собой',
      'Forward private networks': 'Проброс приватных сетей',
      'Route traffic to 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 through VPN': 'Маршрутизировать 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 через VPN',
      'NAT masquerade': 'Маскарадинг NAT',
      'Firewall mode': 'Режим Firewall',
      'Inter-profile access': 'Доступ между профилями',
      'Inter-profile exceptions affected: {}': 'Затронуто межпрофильных исключений: {}',
      'Rename profile': 'Переименовать профиль',
      'Rename profile "{}" to "{}"?': 'Переименовать профиль «{}» в «{}»?',
      'Rename and remove exceptions': 'Переименовать и удалить исключения',
      'Rename and keep exceptions': 'Переименовать и сохранить исключения',
      'These exceptions will be removed.': 'Эти исключения будут удалены.',
      'Remove profile and exceptions': 'Удалить профиль и исключения',
      'Isolate clients on different profiles': 'Изолировать клиентов разных профилей',
      'Qeli blocks traffic between profiles without changing the system firewall. Same-profile client access is configured separately.':
        'Qeli блокирует трафик между профилями без изменения системного фаервола. Доступ внутри профиля настраивается отдельно.',
      'Exceptions are bidirectional and apply to the two named accounts only. Save and restart the VPN worker to apply.':
        'Исключения двусторонние и действуют только для двух указанных пользователей. Для применения сохраните настройки и перезапустите VPN-воркер.',
      'Inter-profile exception': 'Исключение между профилями',
      "Select user": "Выберите пользователя",
      "Left profile": "Профиль слева",
      "Left user": "Пользователь слева",
      "Right profile": "Профиль справа",
      "Right user": "Пользователь справа",
      "Reload users": "Обновить пользователей",
      "Loading users…": "Загрузка пользователей…",
      "Could not load users. Retry to select accounts.": "Не удалось загрузить пользователей. Обновите список для выбора.",
      "Select a profile and user on both sides of each exception.": "Выберите профиль и пользователя с обеих сторон каждого исключения.",
      "Select two different profiles for an exception.": "Выберите два разных профиля для исключения.",
      "This inter-profile exception is already listed.": "Это исключение между профилями уже добавлено.",
      "A selected profile or user is unavailable. The saved exception is preserved.": "Выбранный профиль или пользователь недоступен. Сохранённое исключение оставлено без изменений.",
      'Add peer pair': 'Добавить пару пиров',
      'managed — Qeli (default)': 'managed — управляет Qeli (по умолчанию)',
      'external — host or router': 'external — управляет хост или маршрутизатор',
      'Applies to all profiles. In external mode, configure firewall, NAT and forwarding outside Qeli.':
        'Действует для всех профилей. В режиме external настройте фаервол, NAT и форвардинг вне Qeli.',
      'Changing this mode requires a full restart of Qeli, not just of the VPN worker.':
        'Для смены режима нужен полный перезапуск Qeli. Перезапуска одного VPN-воркера недостаточно.',
      'Full Qeli restart pending.': 'Требуется полный перезапуск Qeli.',
      'Use Apply & Restart on systemd, or restart the entire container.':
        'Для systemd нажмите «Применить и перезапустить». Если Qeli в контейнере — перезапустите весь контейнер.',
      'External firewall: NAT and forwarding values are saved but not applied by Qeli.':
        'Внешний фаервол: настройки NAT и форвардинга сохраняются, но Qeli их не применяет.',
      'Firewall external: Qeli does not apply NAT or forwarding settings.':
        'Внешний фаервол: Qeli не применяет настройки NAT и форвардинга.',
      "MASQUERADE client traffic through the server's internet interface": 'MASQUERADE трафика клиентов через интернет-интерфейс сервера',
      'Interface:': 'Интерфейс:',
      'Pushed routes': 'Проброшенные маршруты',
      'Routes advertised to clients — they install them automatically (e.g. reach a LAN behind the server)':
        'Маршруты, анонсируемые клиентам — они ставятся автоматически (напр. доступ к LAN за сервером)',
      'Leave the gateway empty and clients use this profile tun address:':
        'Оставьте шлюз пустым — клиенты возьмут tun-адрес этого профиля:',
      '; an empty metric means 100.': '; пустая метрика означает 100.',
      'network, e.g. 10.20.0.0/16': 'сеть, напр. 10.20.0.0/16',
      'gateway, e.g. 10.0.0.1': 'шлюз, напр. 10.0.0.1',
      'metric, e.g. 100': 'метрика, напр. 100',
      'The network to advertise, in CIDR form. Required.': 'Анонсируемая сеть в формате CIDR. Обязательное поле.',
      'Next-hop IP address (NOT a subnet). Optional — defaults to the profile tun address.':
        'IP-адрес следующего хопа (НЕ подсеть). Необязательно — по умолчанию tun-адрес этого профиля.',
      'Route metric (lower = higher priority). Optional — defaults to 100.':
        'Метрика маршрута (меньше = выше приоритет). Необязательно — по умолчанию 100.',
      '+ Add pushed route': '+ Добавить маршрут',

      // ── config: dns ──
      'Enable DNS proxy': 'Включить DNS-прокси',
      'Forward client DNS queries through the server, prevents DNS leaks': 'Проксировать DNS-запросы клиентов через сервер, предотвращает DNS-утечки',
      'Should match the VPN gateway IP': 'Должен совпадать с IP шлюза VPN',
      'Listen port': 'Порт прослушивания',
      'Standard DNS port is 53': 'Стандартный DNS-порт — 53',
      'Upstream protocol': 'Протокол upstream',
      'Protocol for upstream DNS queries': 'Протокол для upstream DNS-запросов',
      'UDP (faster)': 'UDP (быстрее)',
      'TCP (reliable)': 'TCP (надёжнее)',
      'Cache size': 'Размер кэша',
      'Number of DNS entries to cache': 'Сколько DNS-записей кэшировать',
      '0 disables caching; up to 10000 entries and 16 MiB of cached packets per profile':
        '0 отключает кэш; до 10 000 записей и 16 МиБ кэшированных пакетов на профиль',
      'Timeout (seconds)': 'Таймаут (сек)',
      'Upstream query timeout': 'Таймаут upstream-запроса',
      'Upstream DNS servers': 'Upstream DNS-серверы',
      'Queries are forwarded to these servers in order': 'Запросы пересылаются этим серверам по порядку',
      '+ Add upstream server': '+ Добавить upstream-сервер',
      'Domain blocklist': 'Чёрный список доменов',
      'Queries for these domains (and subdomains) are refused — basic ad/tracker blocking': 'Запросы к этим доменам (и поддоменам) отклоняются — базовая блокировка рекламы/трекеров',
      '+ Add blocked domain': '+ Добавить домен в блок',

      // ── config: dhcp ──
      'qeli sessions receive their authenticated addresses from the built-in': 'qeli-сессии получают аутентифицированные адреса из встроенного',
      'from DHCP. Enable this DHCPv4 server only for other devices on a local server-side TAP segment. It does not turn qeli into a transparent Ethernet bridge between sessions. Leave it off for normal TUN and qeli-client TAP profiles.': 'не через DHCP. Включайте этот DHCPv4-сервер только для других устройств в локальном серверном сегменте TAP. Он не превращает qeli в прозрачный Ethernet-мост между сессиями. Для обычного TUN и клиентских TAP-профилей qeli оставьте его выключенным.',
      'IP pool': 'пул IP',
      '(the': '(секция',
      'section above —': 'выше —',
      '/ static reservations),': 'CIDR / статические резервации),',
      'not': 'не',
      'Enable DHCP server': 'Включить DHCP-сервер',
      'Automatically assign IPs via DHCP (mainly useful for TAP mode)': 'Автоматически выдавать IP по DHCP (в основном для режима TAP)',
      'DHCP listen address': 'Адрес прослушивания DHCP',
      'Leave empty for this profile interface on UDP/67': 'Оставьте пустым для интерфейса этого профиля на UDP/67',
      'Pool start IP': 'Начальный IP пула',
      'First IP to hand out via DHCP': 'Первый IP для выдачи по DHCP',
      'Pool end IP': 'Конечный IP пула',
      'Last IP to hand out via DHCP': 'Последний IP для выдачи по DHCP',
      'How long a DHCP lease is valid': 'Сколько действует аренда DHCP',
      'Domain name': 'Доменное имя',
      'Pushed to clients as search domain': 'Передаётся клиентам как search-домен',

      // ── config: obfuscation ──
      'Mode': 'Режим',
      'fake-tls = mimic a TLS 1.3 handshake. obfs = ChaCha20 stream (structure-free). Must match the client.': 'fake-tls = имитация рукопожатия TLS 1.3. obfs = поток ChaCha20 (без структуры). Должно совпадать с клиентом.',
      'fake-tls (mimic TLS)': 'fake-tls (имитация TLS)',
      'obfs (random stream)': 'obfs (случайный поток)',
      'obfs fronting': 'obfs fronting',
      'websocket wraps the nonce exchange in an HTTP Upgrade (beats "fully-encrypted" DPI). Must match the client.': 'websocket оборачивает обмен nonce в HTTP Upgrade (обходит DPI «полностью зашифрованного»). Должно совпадать с клиентом.',
      'websocket (recommended)': 'websocket (рекомендуется)',
      'none (raw nonce)': 'none (сырой nonce)',
      'Required for obfs mode — must match the client exactly': 'Обязательно для режима obfs — должно точно совпадать с клиентом',
      'Generate': 'Сгенерировать',
      'SNI (Server Name)': 'SNI (имя сервера)',
      'SNI in generated fake-TLS share links. REALITY links use the proxy target automatically.':
        'SNI в создаваемых ссылках fake-TLS. В ссылках REALITY автоматически используется адрес прокси.',
      'Domain in the fake TLS ClientHello — should be a real CDN/HTTPS site': 'Домен в фейковом TLS ClientHello — должен быть реальным CDN/HTTPS-сайтом',
      'TLS session ID': 'TLS session ID',
      'Include a random TLS session ID (more realistic handshake)': 'Включать случайный TLS session ID (реалистичнее рукопожатие)',
      'Enabled (recommended)': 'Включено (рекомендуется)',
      'Key-share entropy (bytes)': 'Энтропия key_share (байт)',
      'Size of the decoy key_share in the fake ClientHello': 'Размер ложного key_share в фейковом ClientHello',
      'Decoy SNI pool': 'Пул ложных SNI',
      'Candidate camouflage hostnames (config-surfaced; per-profile override of the built-in list)': 'Кандидаты-хосты для камуфляжа (в конфиге; переопределение встроенного списка на профиль)',
      '+ Add SNI': '+ Добавить SNI',
      'Supported groups (key-exchange)': 'Поддерживаемые группы (обмен ключами)',
      'Named groups advertised in the fake ClientHello (e.g. x25519, secp256r1)': 'Именованные группы в фейковом ClientHello (напр. x25519, secp256r1)',
      '+ Add group': '+ Добавить группу',
      'Genuine browser TLS 1.3. "Foreign"/prober traffic is transparently proxied to a real HTTPS site; our clients are recognised by a REALITY short_id token and (optionally) terminated with real TLS.':
        'Настоящий браузерный TLS 1.3. «Чужой»/зондирующий трафик прозрачно проксируется на реальный HTTPS-сайт; наши клиенты опознаются по токену REALITY short_id и (опционально) терминируются настоящим TLS.',
      'Camouflage target (real site)': 'Камуфляж-цель (реальный сайт)',
      'Where non-client / prober TLS is proxied — a real HTTPS site whose cert the prober sees': 'Куда проксируется не-клиентский / зондирующий TLS — реальный HTTPS-сайт, чей сертификат видит зонд',
      'Target port': 'Порт цели',
      'usually 443': 'обычно 443',
      'Peek timeout (ms)': 'Таймаут подглядывания (мс)',
      'How long to read the ClientHello before classifying client vs probe (high-latency safe). Default 1500.': 'Сколько читать ClientHello до классификации клиент/зонд (безопасно для высокой задержки). По умолч. 1500.',
      'Genuine TLS termination': 'Полноценная TLS-терминация',
      'Terminate our authenticated clients with a real TLS 1.3 session and run the qeli tunnel inside it — real TLS on the wire (Xray-REALITY level). Off = plain fake-TLS handshake (TLS-shaped, directly on the socket).':
        'Терминировать наших аутентифицированных клиентов настоящей TLS 1.3-сессией и гнать туннель qeli внутри — настоящий TLS на проводе (уровень Xray-REALITY). Выкл = обычный fake-TLS (форма TLS прямо на сокете).',
      'Requires at least one short_id.': 'Требуется хотя бы один short_id.',
      'Hand-rolled TLS stack': 'Собственный TLS-стек',
      "Borrow the target's real certificate chain and mirror its ServerHello JA3S (Xray-REALITY parity). OFF falls back to rustls (self-signed cert + rustls JA3S — weaker camouflage).":
        'Заимствует реальную цепочку сертификатов цели и зеркалит её ServerHello JA3S (паритет Xray-REALITY). ВЫКЛ откатывается на rustls (self-signed + rustls JA3S — слабее камуфляж).',
      'Accepted short_ids': 'Принимаемые short_ids',
      '(hex, ≤8 bytes / 16 chars)': '(hex, ≤8 байт / 16 симв.)',
      'REALITY tokens that mark a connection as one of our clients. Each client sets a matching': 'Токены REALITY, помечающие соединение как наше. Каждый клиент задаёт совпадающий',
      '. Empty = fall back to ALPN-absence detection.': '. Пусто = фолбэк-детект по отсутствию ALPN.',
      '+ Add short_id': '+ Добавить short_id',
      'Random padding': 'Случайная набивка',
      'Add random bytes to each packet to disguise payload size patterns': 'Добавлять случайные байты к пакетам, скрывая паттерны размеров',
      'Min padding (bytes)': 'Мин. набивка (байт)',
      'Max padding (bytes)': 'Макс. набивка (байт)',
      'Probability': 'Вероятность',
      'Fraction of packets that get padding (0.0–1.0)': 'Доля пакетов с набивкой (0.0–1.0)',
      'Randomize length': 'Случайная длина',
      'Random length in [min,max]; off = fixed min': 'Случайная длина в [min,max]; выкл = фиксированный min',
      'Heartbeat / keep-alive': 'Контроль и поддержание соединения',
      'Send periodic dummy packets to prevent connection timeouts and normalize traffic timing': 'Слать периодические пустышки, чтобы не было таймаутов и нормализовать тайминг трафика',
      'Interval (ms)': 'Интервал (мс)',
      'How often to send heartbeats': 'Как часто слать heartbeat',
      'Jitter (ms)': 'Джиттер (мс)',
      'Random delay ±jitter to prevent timing fingerprints': 'Случайная задержка ±jitter против таймингового фингерпринта',
      'Payload size (bytes)': 'Размер нагрузки (байт)',
      'Size of dummy data in heartbeat packets': 'Размер пустых данных в heartbeat-пакетах',
      'TLS record fragmentation': 'Фрагментация TLS-записей',
      'Split handshake records into multiple TCP segments — defeats DPI that looks for full records': 'Разбивать записи рукопожатия на несколько TCP-сегментов — против DPI, ищущего целые записи',
      'Min chunk (bytes)': 'Мин. чанк (байт)',
      'Max chunk (bytes)': 'Макс. чанк (байт)',
      'Max fragments': 'Макс. фрагментов',
      'HTTP/2 frame masking': 'Маскировка под HTTP/2',
      'Interleave traffic with synthetic HTTP/2 frames so the stream resembles HTTP/2-over-TLS': 'Перемежать трафик синтетическими HTTP/2-кадрами, чтобы поток походил на HTTP/2-over-TLS',
      'Frame ratio': 'Доля кадров',
      'Fraction of synthetic frames mixed in (0.0–1.0)': 'Доля подмешиваемых синтетических кадров (0.0–1.0)',
      'Traffic normalization': 'Нормализация трафика',
      'Pad packets up to fixed "round" sizes so payload lengths leak no information': 'Дополнять пакеты до фиксированных «круглых» размеров, чтобы длины не утекали',
      'Randomize sequence': 'Случайный порядок',
      'Shuffle the order in which round sizes are applied': 'Перемешивать порядок применения круглых размеров',
      'Round sizes (bytes)': 'Круглые размеры (байт)',
      'Packets are padded up to the next size in this set': 'Пакеты дополняются до следующего размера из набора',
      '+ Add round size': '+ Добавить размер',
      'Anti-fingerprinting': 'Анти-фингерпринтинг',
      'Add handshake jitter': 'Джиттер рукопожатия',
      'QUIC masking': 'Маскировка под QUIC',
      'UDP only': 'только UDP',
      'Wrap UDP packets in fake QUIC headers to look like QUIC/HTTP3 traffic': 'Оборачивать UDP-пакеты в фейковые QUIC-заголовки под трафик QUIC/HTTP3',
      'Connection-ID length (bytes)': 'Длина Connection-ID (байт)',
      'QUIC CID size in the synthetic header': 'Размер QUIC CID в синтетическом заголовке',
      'QUIC version': 'Версия QUIC',
      'Version number advertised (1 = RFC 9000)': 'Анонсируемый номер версии (1 = RFC 9000)',
      'Stream bonding (multipath)': 'Объединение потоков (multipath)',
      'Uses several parallel TCP connections in one tunnel session.': 'Несколько параллельных TCP-соединений в одной сессии туннеля.',
      'Max streams': 'Макс. потоков',
      'Adaptive ramp': 'Адаптивный разгон',
      'Client auto-ramps 1→max by measured throughput (max becomes a ceiling). Off = open exactly max.': 'Клиент авторазгоняется 1→max по измеренной скорости (max становится потолком). Выкл = открывать ровно max.',

      // ── config: performance ──
      'Max simultaneous clients': 'Макс. одновременных клиентов',
      'Maximum number of connected clients per profile': 'Макс. число подключённых клиентов на профиль',
      'Handshake timeout (s)': 'Таймаут рукопожатия (с)',
      'Max time for key exchange + authentication': 'Макс. время на обмен ключами + аутентификацию',
      'Idle timeout (s)': 'Таймаут простоя (с)',
      'Disconnect clients with no traffic for this long. 0 = never.': 'Отключать клиентов без трафика дольше этого. 0 = никогда.',
      'Rate limit (packets/s)': 'Лимит (пакетов/с)',
      'Per-session packet rate cap (anti-flood)': 'Потолок скорости пакетов на сессию (анти-флуд)',
      'New-session burst (max)': 'Всплеск новых сессий (макс.)',
      'Max fresh sessions per source IP per window (connection-flood guard)': 'Макс. новых сессий с одного IP за окно (защита от флуда подключений)',
      'New-session window (s)': 'Окно новых сессий (с)',
      'Window for the new-session burst limit': 'Окно для лимита всплеска новых сессий',
      'TCP_NODELAY': 'TCP_NODELAY',
      "Disable Nagle's algorithm — lower latency, less throughput": 'Отключить алгоритм Нейгла — меньше задержка, меньше пропускная способность',
      'Keepalive interval (s)': 'Интервал keepalive (с)',
      'TCP keepalive probe interval': 'Интервал TCP keepalive-проб',
      'Send buffer (bytes)': 'Буфер отправки (байт)',
      '0 = OS autotuning; non-zero = fixed send buffer': '0 — автонастройка ОС; другое значение — фиксированный буфер отправки',
      'Recv buffer (bytes)': 'Буфер приёма (байт)',
      '0 = OS autotuning; non-zero = fixed receive buffer': '0 — автонастройка ОС; другое значение — фиксированный буфер приёма',
      'Read buffer size (bytes)': 'Размер буфера чтения (байт)',
      'Buffer for reading from the TUN interface': 'Буфер для чтения из интерфейса TUN',
      'Write buffer size (bytes)': 'Размер буфера записи (байт)',
      'Buffer for writing to the TUN interface': 'Буфер для записи в интерфейс TUN',
      'Read timeout (ms)': 'Таймаут чтения (мс)',
      'Poll timeout on the TUN read loop': 'Таймаут опроса в цикле чтения TUN',
      'Max pending packets': 'Макс. пакетов в очереди',
      'Queue size for outgoing packets before dropping': 'Размер очереди исходящих пакетов до отбрасывания',

      // ── config: JSON/raw views ──
      'server config (saved as INI)': 'конфиг сервера (сохраняется как INI)',
      'Format': 'Форматировать',
      'on-disk INI — verbatim, comments preserved': 'INI с диска — дословно, комментарии сохранены',
      'Saved to the file': 'Сохраняется в файл',
      'verbatim': 'дословно',
      '— keeps your hand-written comments. Validated by parsing before write. Restart the server to apply.': '— сохраняет ваши комментарии. Перед записью проверяется парсингом. Перезапустите сервер для применения.',
      'Path:': 'Путь:',

      // ── logs ──
      'All levels': 'Все уровни',
      'Log level filters': 'Фильтры уровней журнала',
      'ERROR': 'ERROR',
      'WARN': 'WARN',
      'INFO': 'INFO',
      'DEBUG': 'DEBUG',
      'lines': 'строк',
      'Search logs…': 'Поиск в журнале…',
      'No log entries match the current filter': 'Нет записей под текущий фильтр',
      'Showing': 'Показано',
      'Bottom': 'Вниз',

      // ── client tab (outbound tunnels) ──
      'Import qeli:// link': 'Импорт qeli://-ссылки',
      'Paste INI config': 'Вставить INI-конфиг',
      'Add manually': 'Добавить вручную',
      'Outbound connections: this box dials out to other qeli servers (a client role). Add one by importing a qeli:// link, filling the form, or pasting a full INI config, then Connect.':
        'Исходящие подключения: этот узел сам дозванивается до других qeli-серверов (роль клиента). Добавьте профиль импортом qeli://-ссылки, через форму или вставкой полного INI-конфига, затем нажмите «Подключить».',
      'No client profiles yet — Import a qeli:// link or Add one manually.':
        'Профилей пока нет — импортируйте qeli://-ссылку или добавьте вручную.',
      'Server': 'Сервер',
      '↻ autostart': '↻ автозапуск',
      '⚠ full-tunnel': '⚠ полный туннель',
      '● Connected': '● Подключён',
      '○ Disconnected': '○ Отключён',
      'Connect': 'Подключить',
      'Disconnect': 'Отключить',
      'Connection string': 'Строка подключения',
      'Profile name': 'Имя профиля',
      'auto from the link': 'авто из ссылки',
      'Import': 'Импортировать',
      'Edit profile': 'Изменить профиль',
      'Add client profile': 'Добавить клиентский профиль',
      '↤ Form view': '↤ Форма',
      'Raw INI ↦': 'Сырой INI ↦',
      'Name': 'Имя',
      'Server (host:port)': 'Сервер (host:port)',
      'Wire mode': 'Режим канала',
      'User': 'Пользователь',
      'Pinned server key (hex)': 'Пиннингованный ключ сервера (hex)',
      '(required for reality-tls)': '(обязательно для reality-tls)',
      'from qeli show-identity': 'из qeli show-identity',
      'QUIC masking (UDP only) — mask the handshake as QUIC': 'Маскировка QUIC (только UDP) — маскирует рукопожатие под QUIC',
      'Auto-connect this profile when the server/panel starts': 'Автоподключение профиля при старте сервера/панели',
      'Route ALL private ranges (RFC1918) through the tunnel — server-pushed routes apply regardless':
        'Заворачивать ВСЕ приватные диапазоны (RFC1918) в туннель — маршруты, раздаваемые сервером, применяются в любом случае',
      'Allow direct peer connections': 'Разрешить прямую связь',
      'Keep direct connections while idle': 'Поддерживать прямую связь в простое',
      'Enable idle renewal on both clients.': 'Включите продление в простое на обоих клиентах.',
      'Full-tunnel (route ALL traffic) — can cut off this panel / SSH on a server box.':
        'Полный туннель (ВЕСЬ трафик) — на сервере может отрезать эту панель / SSH.',
      'Need dev / mtu / dns / kill_switch / [logging]? Switch to Raw INI for the full config.':
        'Нужны dev / mtu / dns / kill_switch / [logging]? Переключитесь на «Сырой INI» для полного конфига.',
      'Client config (INI)': 'Конфиг клиента (INI)',
      'Every client key: server, proto, user, pass, key, bind_static, mode, sni, reality_sid, obfs_key, front, quic, dev, mtu, gateway, route_local, kill_switch, dns, autostart and [logging]. See client.conf.':
        'Все ключи клиента: server, proto, user, pass, key, bind_static, mode, sni, reality_sid, obfs_key, front, quic, dev, mtu, gateway, route_local, kill_switch, dns, autostart и [logging]. См. client.conf.',
      'Save': 'Сохранить',
      'Deleted': 'Удалено',

      // ── dashboard: host metrics + per-user usage (Tier) ──
      'Host load': 'Нагрузка хоста',
      'Attention required': 'Требует внимания',
      'Metrics unavailable': 'Метрики недоступны',
      'Collecting metrics…': 'Сбор метрик…',
      'Connections': 'Соединения',
      'Host uptime': 'Аптайм хоста',
      'Service uptime': 'Аптайм службы',
      'Time since the Qeli service process started': 'Время работы процесса службы Qeli',
      '1 / 5 / 15 min': '1 / 5 / 15 мин',
      'Memory usage': 'Использование памяти',
      'Disk usage': 'Использование диска',
      'Tunnel throughput': 'Пропускная способность',
      'Average load': 'Средняя нагрузка',
      'qeli proc': 'процесс qeli',
      'memory': 'память',
      'disk': 'диск',
      '— Profile:': '— Профиль:',
      'WAN net': 'сеть WAN',
      'conns · uptime': 'соедин. · аптайм',
      'collecting…': 'сбор данных…',
      '⤓ Backup': '⤓ Бэкап',
      '⤒ Restore': '⤒ Восстановить',
      'Data usage': 'Использование трафика',
      'Download': 'Загрузка',
      'Upload': 'Отдача',
      'Quota': 'Квота',
      'Download quota': 'Квота загрузки',
      'Connection count': 'Подключений',
      'NAT masquerade is enabled on a profile, but `iptables` is not installed — full-tunnel internet egress will NOT work. Install it: apt install iptables.':
        'На профиле включён NAT masquerade, но `iptables` не установлен — полнотуннельный выход в интернет НЕ работает. Установите: apt install iptables.',

      // ── quick start page ──
      'One-click presets': 'Пресеты в один клик',
      'All masking modes': 'Все режимы маскировки',
      'the full multiprofile set — configure any of these on the Config page': 'полный набор мультипрофиля — настраивается на странице «Конфигурация»',
      'Transport · Port': 'Транспорт · Порт',
      'What it does': 'Что делает',
      'Launch': 'Запустить',
      'Action': 'Действие',
      'Pick a masking mode below. The panel builds a ready profile for you — TUN interface, NAT egress, in-tunnel DNS, an IP pool and the full obfuscation stack with the curated stealth posture (Poisson flow-shaping instead of a fixed heartbeat, MTU 1400, stream bonding on TCP) — saves it, and restarts the server.':
        'Выберите режим маскировки ниже. Панель соберёт готовый профиль — интерфейс TUN, NAT-выход, DNS в туннеле, пул IP и полный стек обфускации с боевой stealth-постурой (Poisson flow-shaping вместо фиксированного heartbeat, MTU 1400, объединение потоков на TCP) — сохранит и перезапустит сервер.',
      'Genuine TLS 1.3 carries the tunnel — indistinguishable from a real HTTPS site, beats active probing. Best default.':
        'Туннель внутри настоящего TLS 1.3 — неотличимо от реального HTTPS-сайта, устойчив к активному зондированию. Лучший выбор по умолчанию.',
      'REALITY proxy: foreign / prober traffic is bridged to a real site; our clients are recognised by a short_id token (fake-TLS, no inner TLS).':
        'REALITY-прокси: чужой/зондирующий трафик проксируется на реальный сайт; наши клиенты опознаются по токену short_id (fake-TLS, без внутреннего TLS).',
      'Mimics a TLS 1.3 handshake. Near-zero overhead — the lightweight default.':
        'Имитирует рукопожатие TLS 1.3. Почти без накладных расходов — лёгкий вариант.',
      'ChaCha20 stream inside binary WebSocket frames. HTTP Upgrade changes the initial wire signature; DPI resistance depends on the network.':
        'Поток ChaCha20 внутри бинарных кадров WebSocket. HTTP Upgrade меняет начальную сигнатуру; устойчивость к DPI зависит от сети.',
      'ChaCha20 stream obfuscation without fronting — bare random-looking stream.':
        'Обфускация ChaCha20 без фронтинга — голый случайный поток.',
      'Raw tunnel, no obfuscation. For debugging or fully trusted links only.':
        'Голый туннель без обфускации. Только для отладки или полностью доверенных каналов.',
      'fake-TLS handshake over UDP. Lower latency than TCP-carried modes.':
        'fake-TLS-рукопожатие поверх UDP. Меньше задержка, чем у TCP-режимов.',
      'fake-TLS + QUIC masking — looks like QUIC / HTTP3 traffic. Best for mobile.':
        'fake-TLS + маскировка под QUIC — выглядит как трафик QUIC / HTTP3. Лучший для мобильных.',
      'ChaCha20 stream obfuscation over UDP.': 'Обфускация потока ChaCha20 поверх UDP.',
      'obfs + AmneziaWG-style junk preamble — prepends jc random junk packets before the handshake (the Amnezia analog). Both ends need the same jc.':
        'obfs + junk-преамбула в стиле AmneziaWG — добавляет jc случайных junk-пакетов перед рукопожатием (аналог Amnezia). На обоих концах нужен одинаковый jc.',

      // ── usage modal ──
      'Data cap (GB)': 'Лимит трафика (ГБ)',
      'Download cap (GB)': 'Лимит загрузки (ГБ)',
      '— 0 = unlimited': '— 0 = без лимита',
      '— 0 = unlimited · counts download only': '— 0 = без лимита · считается только загрузка',
      'Expire in (days)': 'Истекает через (дней)',
      '— 0 = never': '— 0 = никогда',
      'Or until date': 'Или до даты',
      'Data cap & expiry': 'Лимит трафика и срок',
      'Reset': 'Сбросить',

      // ── i18n audit: nav / dashboard / logs / users ──
      'Quick start': 'Быстрый старт',
      'Download /etc/qeli backup (.tar.gz). Local routing hook files are excluded.': 'Скачать резервную копию /etc/qeli (.tar.gz). Локальные файлы хуков маршрутизации исключены.',
      'Restore /etc/qeli from a backup .tar.gz': 'Восстановить /etc/qeli из бэкапа .tar.gz',
      '100 lines': '100 строк',
      '200 lines': '200 строк',
      '500 lines': '500 строк',
      '1000 lines': '1000 строк',
      'Clear': 'Очистить',
      'Set data cap / expiry': 'Задать лимит / срок',
      'Reset usage counter': 'Сбросить счётчик',
      'Reset usage': 'Сброс счётчика',

      // ── i18n audit: config — origins / traffic shaping ──
      '+ Add origin': '+ Добавить origin',
      'Allowed browser origins (CSRF)': 'Разрешённые browser-origins (CSRF)',
      'Extra origins the panel accepts mutating requests from, for access via a domain / reverse proxy whose host differs from the bind. Without these a public panel loads but every save returns 403. Use host or host:port (e.g. panel.example.com, panel.example.com:8443). The bind, loopback and public host are always allowed.':
        'Дополнительные origin, от которых панель принимает мутирующие запросы — для доступа через домен / reverse-proxy, чей хост отличается от bind. Без них публичная панель открывается, но любой save возвращает 403. Формат host или host:port (напр. panel.example.com, panel.example.com:8443). Bind, loopback и публичный хост разрешены всегда.',
      'Add profile': 'Добавить профиль',
      'Traffic shaping (idle cover)': 'Шейпинг трафика (cover в простое)',
      'Idle gap mean (ms)': 'Средний интервал в простое (мс)',
      'Mean of the exponential inter-cover gap': 'Среднее экспоненциального интервала между cover-пакетами',
      'Idle gap min (ms)': 'Мин. интервал в простое (мс)',
      'Idle gap max (ms)': 'Макс. интервал в простое (мс)',
      'Cover budget (bytes/sec)': 'Бюджет cover (байт/с)',
      'Max cover traffic; 0 = none': 'Макс. cover-трафик; 0 = нет',
      'Cover size min (bytes)': 'Мин. размер cover (байт)',
      'Cover size max (bytes)': 'Макс. размер cover (байт)',
      'Stealth — trade speed for DPI cover': 'Stealth — скорость в обмен на DPI-cover',
      'Rate-caps the data plane and runs cover under load, breaking the bulk-download size + timing tell. Sacrifices throughput.':
        'Ограничивает скорость дата-плейна и гонит cover под нагрузкой, ломая size+timing-теллы bulk-загрузки. Жертвует пропускной способностью.',
      'Stealth rate cap (Mbps)': 'Потолок скорости stealth (Мбит/с)',
      'Lower = less like a bulk download (and slower)': 'Ниже = меньше похоже на bulk-загрузку (и медленнее)',

      // ── i18n audit: config misc / users modal / placeholders ──
      '● Unsaved changes': '● Несохранённые изменения',
      'recommended': 'рекомендуется',
      'gateway (optional)': 'шлюз (необязательно)',
      'new admin password': 'новый пароль администратора',
      'username': 'имя пользователя',
      '$argon2id$… (leave empty for open access)': 'хеш argon2id… (пусто = открытый доступ)',
      'Reset the lifetime usage counter for': 'Сбросить счётчик трафика для',
      'to zero? The data cap and expiry stay unchanged.': 'в ноль? Лимит и срок действия не изменятся.',
      'enter password': 'введите пароль',
      'gateway (opt)': 'шлюз (необяз.)',

      // ── notifications page ──
      'Notifications': 'Уведомления',
      'Get alerted on key server events via Telegram and a generic webhook. The two channels are fully independent — each has its own switch, credentials, event selection and test. Outbound TLS certificates are verified; sends are best-effort and never block the data plane.':
        'Получайте оповещения о ключевых событиях сервера через Telegram и произвольный webhook. Каналы полностью независимы — у каждого свой переключатель, реквизиты, набор событий и тест. Сертификаты исходящего TLS проверяются; отправка best-effort и не блокирует дата-плейн.',
      'Server name': 'Имя сервера',
      'Prefixed to every notification so several servers reporting to one Telegram chat / webhook are distinguishable (e.g. "[prod-eu] …"). Empty = omit.':
        'Подставляется в начало каждого уведомления, чтобы различать несколько серверов, шлющих в один Telegram-чат / webhook (например, «[prod-eu] …»). Пусто = не добавлять.',
      'Send messages through a Telegram bot.': 'Отправка сообщений через Telegram-бота.',
      'Telegram notifications': 'Уведомления Telegram',
      'POST a JSON payload to any HTTP(S) endpoint.': 'POST JSON на любой HTTP(S)-эндпоинт.',
      'Webhook notifications': 'Уведомления webhook',
      'Notify on': 'Уведомлять о',
      'Save changes': 'Сохранить изменения',
      'Reload this page before saving.': 'Перезагрузите страницу перед сохранением.',
      'Notification settings were not loaded:': 'Настройки уведомлений не загружены:',
      'Notification settings were not loaded: ': 'Настройки уведомлений не загружены: ',
      'Test sent — see the result': 'Тест отправлен — см. результат',
      'Loading notification settings…': 'Загружаем настройки уведомлений…',
      'Could not load current notification settings': 'Не удалось загрузить актуальные настройки уведомлений',
      'Delivery channels': 'Каналы доставки',
      'Shared settings': 'Общие настройки',
      'Shown in messages from both channels. Optional.': 'Имя отображается в сообщениях обоих каналов. Поле необязательное.',
      'Automatic notifications': 'Автоматическая отправка',
      'Destination': 'Получатель',
      'Get a bot token from @BotFather.': 'Токен бота можно получить в @BotFather.',
      'Leave blank to keep the saved token.': 'Пустое поле сохраняет действующий токен.',
      'Token saved': 'Токен сохранён',
      'ID of the user, group or channel that receives messages.': 'ID пользователя, группы или канала для получения сообщений.',
      'Receives events as JSON over HTTP POST. Use HTTPS for encrypted delivery.': 'Получает события в формате JSON через HTTP POST. HTTPS шифрует доставку.',
      'Sending test…': 'Отправляем тест…',
      'Fill in the destination to send a test.': 'Укажите получателя для пробной отправки.',
      'Uses the values entered here.': 'Тест использует значения из полей.',
      'Saving with Telegram disabled removes the bot token.': 'При сохранении настроек с выключенным Telegram токен бота удаляется.',
      'Will be enabled': 'Включится после сохранения',
      'Will be disabled': 'Выключится после сохранения',
      'Reload settings before saving.': 'Обновите настройки перед сохранением.',
      'No unsaved changes': 'Все изменения сохранены',
      'Test notification sent': 'Пробное уведомление отправлено',
      'Test delivery failed': 'Доставить пробное уведомление не удалось',
      'Saving…': 'Сохраняем…',
      'No events selected': 'События не выбраны',
      'Select an event or add a log rule for automatic delivery.': 'Выберите событие или добавьте правило журнала для автоматической отправки.',
      'Server log rules': 'Правила журнала сервера',
      '+ Add rule': '+ Добавить правило',
      'Leave the expression empty to forward every message at the selected level.':
        'Оставьте выражение пустым, чтобы отправлять все сообщения выбранного уровня.',
      'No log rules configured for this channel.': 'Для этого канала правила журнала не настроены.',
      'Any level': 'Все уровни',
      'Regular expression': 'Регулярное выражение',
      'Remove log rule': 'Удалить правило журнала',
      'Dropped log messages': 'Пропущено сообщений журнала',
      'Log entry': 'Запись журнала',
      'Notification settings changed while saving; reload and retry': 'Настройки уведомлений изменились. Обновите их и повторите сохранение.',
      'Webhook is enabled but its URL is empty': 'Автоотправка через webhook включена. Укажите URL.',
      'Bot token': 'Токен бота',
      'Create a bot with @BotFather and paste its token. Write-only — leave blank to keep the current one.':
        'Создайте бота через @BotFather и вставьте его токен. Только запись — оставьте пустым, чтобы сохранить текущий.',
      'Current token:': 'Текущий токен:',
      'Chat ID': 'ID чата',
      'Destination chat — your user id, a group, or a channel (e.g. 123456789 or -1001234567890). Message @userinfobot to get yours.':
        'Чат назначения — ваш user id, группа или канал (например, 123456789 или -1001234567890). Узнать свой — напишите @userinfobot.',
      'Generic webhook': 'Произвольный webhook',
      'Webhook URL': 'URL вебхука',
      'An HTTP(S) endpoint that receives a JSON POST: { event, detail, text, ts }. HTTPS recommended.':
        'HTTP(S)-эндпоинт, принимающий JSON POST: { event, detail, text, ts }. Рекомендуется HTTPS.',
      'Events': 'События',
      'Server start / restart': 'Запуск или перезапуск сервера',
      'Qeli started or restarted.': 'Qeli запустился или перезапустился.',
      'Quota breach': 'Превышение квоты',
      'A user hit their data cap or their subscription expired.': 'Пользователь исчерпал лимит трафика или истёк срок подписки.',
      'Panel login lockout': 'Блокировка входа в панель',
      'An IP was locked out after too many failed panel logins.': 'IP заблокирован после слишком многих неудачных входов в панель.',
      'VPN auth IP lockout': 'Блокировка IP (VPN-авторизация)',
      'An IP was locked out after repeated wrong VPN login/password.': 'IP заблокирован после повторного неверного логина/пароля VPN.',
      'Config restored': 'Конфиг восстановлен',
      'Settings were restored from a backup.': 'Настройки восстановлены из резервной копии.',
      'Client connected': 'Клиент подключился',
      'A client established a new VPN session. This event can be frequent.': 'Клиент установил VPN-сессию. Событие может приходить часто.',
      'Client disconnected': 'Клиент отключился',
      'A client VPN session ended.': 'VPN-сессия клиента завершилась.',
      'Send test': 'Отправить тест',
      'Test result': 'Результат теста',
      'Password changed while hashing. Run Hash again.': 'Пароль изменён во время хеширования. Нажмите «Hash» повторно.',
      'Invalid configuration response': 'Некорректный ответ конфигурации',
      'Settings revision unavailable. Reload before saving.': 'Ревизия настроек недоступна. Обновите данные перед сохранением.',
      'Settings changed while loading. Retry to reload.': 'Настройки изменены во время загрузки. Повторите загрузку.',
      'Notification settings saved': 'Настройки уведомлений сохранены',
      'Test sent — see the result below': 'Тест отправлен — см. результат ниже',
      'Save failed': 'Не удалось сохранить',
      'How long an admin login stays valid before re-auth. Valid range: 60 seconds to 30 days. Default 86400 (1 day).': 'Срок действия входа администратора до повторной аутентификации. Допустимо от 60 секунд до 30 дней. По умолчанию 86400 (1 день).',
      'reality-tls = genuine browser-shaped TLS/HTTP/2; fake-tls = TLS-shaped compatibility framing; obfs = structure-free stream. Must match the client.': 'reality-tls = настоящий TLS/HTTP/2 с формой браузера; fake-tls = совместимый TLS-подобный фрейминг; obfs = поток без структуры. Должно совпадать с клиентом.',
      'reality-tls (genuine TLS/HTTP/2)': 'reality-tls (настоящий TLS/HTTP/2)',
      'plain (raw TCP, no masking)': 'plain (чистый TCP без маскировки)',
      'bytes) before the handshake, mimicking AmneziaWG. TCP obfs requires the same': 'байт) перед рукопожатием, имитируя AmneziaWG. Для TCP obfs требуется одинаковое',
      'on both ends; on UDP jc is sender-only and does not need to match.': 'на обеих сторонах; для UDP jc относится только к отправителю и совпадать не обязан.',
      'Maximum positive cover-traffic budget while shaping is enabled': 'Максимальный положительный бюджет cover-трафика при включённом shaping',
      'Test failed': 'Не удалось отправить тест',
      'configure Telegram or a webhook URL first': 'сначала настройте Telegram или URL вебхука',

      // ── blocked IPs page ──
      'Blocked IPs': 'Заблокированные IP',
      'The lockout policy (max attempts, time window, lockout duration) is configured in Configuration → Brute-force Protection; it governs both web-panel login and VPN authentication.':
        'Политика блокировки (число попыток, окно времени, длительность) настраивается в разделе Конфигурация → Защита от брутфорса; действует и на вход в веб-панель, и на VPN-аутентификацию.',
      'Lockout policy': 'Политика блокировки',
      '— panel login and VPN auth are limited independently':
        '— вход в панель и VPN-аутентификация ограничиваются независимо',
      "Policies are saved to INI and applied live when reload succeeds; applying changed thresholds resets that surface's failure counters. Turn a switch off to disable rate-limiting for that surface entirely.":
        'Политики сохраняются в INI и применяются без рестарта при успешной перезагрузке; изменение порогов сбрасывает счётчики этой поверхности. Выключите переключатель, чтобы полностью отключить ограничение для неё.',
      'VPN authentication': 'Аутентификация VPN',
      'Panel login': 'Вход в панель',
      'Saved — applied live': 'Сохранено — применено на лету',
      'Configuration saved and applied without restarting. Existing sessions were kept.': 'Конфигурация сохранена и применена без перезапуска. Активные подключения сохранены.',
      'Compatible settings applied without restarting. Other changes still require a restart.': 'Совместимые настройки применены без перезапуска. Для остальных изменений нужен перезапуск.',
      'Configuration saved. A restart is required to apply these changes.': 'Конфигурация сохранена. Для применения этих изменений нужен перезапуск.',
      'Configuration published, but durable storage could not be confirmed.': 'Конфигурация записана, но сервер не подтвердил её сохранность на диске.',
      'Configuration save was not confirmed. Reload the current configuration before retrying.': 'Сервер не подтвердил сохранение. Загрузите текущую конфигурацию перед повторной попыткой.',
      'Saved — VPN reload requested': 'Сохранено — запрошено обновление VPN worker',
      'Saved — VPN policy awaits worker restart': 'Сохранено — VPN-политика применится при следующем запуске worker',
      'Saved panel policy is not active; check INI and logs before restart': 'Сохранённая политика панели не действует; проверьте INI и журнал перед рестартом',
      'Saved — panel reload failed; VPN policy awaits worker restart': 'Сохранено — перезагрузка панели не удалась; VPN-политика ждёт рестарта worker',
      'Saved — panel settings reload failed; check INI and logs': 'Сохранено — перезагрузка панели не удалась; проверьте INI и журнал',
      'Applies to both web-panel login and VPN authentication':
        'Действует и на вход в веб-панель, и на аутентификацию VPN',
      'After this many failed attempts within the window, a source IP is locked out for the lockout duration.':
        'После стольких неудачных попыток в течение окна IP-адрес источника блокируется на заданное время.',
      'Lockout (seconds)': 'Блокировка (секунды)',
      'Save policy': 'Сохранить политику',
      'Saving applies live and resets the current counters.':
        'Сохранение применяется на лету и сбрасывает текущие счётчики.',
      'Saved & applied': 'Сохранено и применено',
      'Request failed': 'Ошибка запроса',
      'Source IPs currently locked by brute-force protection (repeated wrong passwords). Locks clear on their own after the timeout; here you can release them early.':
        'IP-адреса источников, заблокированные защитой от брутфорса (повторный неверный пароль). Блокировки снимаются сами по истечении таймаута; здесь их можно снять досрочно.',
      'Source IPs currently locked by brute-force protection, kept as two separate journals. Locks clear on their own after the timeout; here you can release them early.':
        'IP-адреса источников, заблокированные защитой от брутфорса, ведутся как два отдельных журнала. Блокировки снимаются сами по истечении таймаута; здесь их можно снять досрочно.',
      'Clear all': 'Очистить все',
      'Unblock ALL currently-blocked addresses?': 'Разблокировать ВСЕ заблокированные адреса?',
      'Failed to unblock': 'Не удалось разблокировать',
      'Failed to clear': 'Не удалось очистить',
      'No blocked IPs.': 'Нет заблокированных IP.',
      'IP address': 'IP-адрес',
      'Failures': 'Неудачных попыток',
      'Unblock in': 'Разблокировка через',
      'Unblock': 'Разблокировать',

      // ── theme ──
      'Theme': 'Тема',
      'System': 'Системная',
      'Interface preferences': 'Настройки интерфейса',
      'Dark': 'Тёмная',
      'Light': 'Светлая',

      // ── misc ──
      'Mbps': 'Мбит/с',
      'User:': 'Пользователь:',
      'burst': 'burst',

      // ── API messages / toasts (server-returned; shown as panel notifications) ──
      'Unauthorized': 'Не авторизован',
      'worker restarting': 'Рабочий процесс перезапускается',
      'unknown channel': 'Неизвестный канал',
      'password field required': 'Требуется поле пароля',
      'password too long (max 1024 bytes)': 'Пароль слишком длинный (макс. 1024 байта)',
      'brute-force settings saved and applied': 'Настройки защиты от брутфорса сохранены и применены',
      'config saved — web/panel settings applied live; restart to apply profile/bind/tun changes': 'Конфиг сохранён — настройки веб-панели применены на лету; перезапустите для применения изменений профиля/бинда/TUN',
      'raw config saved (comments preserved) — web/panel settings applied live; restart to apply profile/bind/tun changes': 'Сырой конфиг сохранён (комментарии сохранены) — настройки веб-панели применены на лету; перезапустите для применения изменений профиля/бинда/TUN',
      'config_path not set — running from in-memory config': 'config_path не задан — работа из конфига в памяти',
      "No recoverable password for this user (created before re-issue was enabled, or the key changed). Reset to issue a new config — the user's old config will stop working.": 'Пароль этого пользователя восстановить нельзя (создан до включения перевыпуска или ключ сменился). Нажмите «Сброс», чтобы выдать новый конфиг — старый конфиг пользователя перестанет работать.',

      // ── blocked IPs ──
      'VPN and panel blocks are listed separately. Both lists use the refresh interval selected in the header.': 'Блокировки VPN и панели показаны отдельно. Оба списка обновляются с интервалом, выбранным в шапке.',
      'Source IPs currently locked by brute-force protection, kept as two separate journals. Locks clear on their own after the timeout; here you can release them early. Auto-refreshes every 5s.':
        'IP-адреса, заблокированные сейчас защитой от подбора; хранятся двумя отдельными журналами. Блокировки снимаются сами по истечении таймаута — здесь их можно снять досрочно. Автообновление каждые 5 с.',

      // ── client config builder ──
      'internal IP': 'внутренний IP',
      'TUN device': 'TUN-устройство',
      '(optional — auto vpnN if blank)': '(необязательно — если пусто, автоматически vpnN)',
      "AmneziaWG junk (must match the server's jc)": 'Мусор AmneziaWG (должен совпадать с jc сервера)',
      'Need mtu / dns / kill_switch / [logging]? Switch to Raw INI for the full config.':
        'Нужны mtu / dns / kill_switch / [logging]? Переключитесь на Raw INI для полной конфигурации.',
      'Only the broad RFC1918 blanket (10/8, 172.16/12, 192.168/16). Routes the server advertises are applied anyway.':
        'Только общий диапазон RFC1918 (10/8, 172.16/12, 192.168/16). Маршруты, анонсируемые сервером, применяются в любом случае.',

      // ── config: authentication / web ──
      'argon2id hash —': 'хэш argon2id —',
      'leave empty to keep the current password': 'оставьте пустым, чтобы сохранить текущий пароль',
      '. Use “Set password” to change it; typing a plaintext or a truncated hash here locks you out of the panel (it is applied verbatim and invalidates every session). To disable authentication entirely, clear this field in the config file on the host — the panel then only starts on a loopback bind.':
        '. Для смены используйте «Задать пароль»; если вписать сюда открытый текст или обрезанный хэш, доступ к панели будет потерян (значение применяется как есть и аннулирует все сессии). Чтобы полностью отключить аутентификацию, очистите это поле в конфигурационном файле на хосте — тогда панель поднимется только на loopback-привязке.',
      'Persist session key across restarts': 'Сохранять ключ сессий между перезапусками',
      'ON (default): sessions survive a restart. Turn OFF for stricter security — the session-signing key is regenerated on every start, so every open session is invalidated when the server restarts (you will have to log in again).':
        'ВКЛ (по умолчанию): сессии переживают перезапуск. ВЫКЛ — строже по безопасности: ключ подписи сессий генерируется заново при каждом старте, поэтому все открытые сессии аннулируются при перезапуске сервера (потребуется войти снова).',
      'CSRF same-origin protection': 'Защита CSRF (same-origin)',
      "Reject mutating requests whose browser origin isn't the bind, loopback, public host, or an allowed origin above.":
        'Отклонять изменяющие запросы, у которых browser-origin не совпадает с привязкой, loopback, публичным хостом или разрешённым origin выше.',
      'Leave ON.': 'Оставьте ВКЛ.',
      'Turn OFF only for a trusted private setup where an upstream strips the Origin header — otherwise any website could drive the panel.':
        'Выключайте только в доверенной приватной установке, где вышестоящий прокси срезает заголовок Origin — иначе управлять панелью сможет любой сайт.',
      'Session lifetime (seconds)': 'Время жизни сессии (секунды)',
      'How long an admin login stays valid before re-auth. Capped at 30 days. Default 86400 (1 day).':
        'Сколько админский вход остаётся действительным до повторной аутентификации. Максимум 30 дней. По умолчанию 86400 (1 сутки).',
      'Reverse-proxy base path': 'Базовый путь для reverse-proxy',
      'Mount the panel under a sub-path (e.g.': 'Разместить панель по под-пути (напр.',
      ') when it sits behind a path-routing proxy. Empty = served at the root.':
        '), когда она стоит за прокси с маршрутизацией по пути. Пусто = отдаётся в корне.',
      'Trusted reverse proxies': 'Доверенные reverse-proxy',
      'CIDRs/IPs of proxies whose': 'CIDR/IP прокси, чьему заголовку',
      'is honoured for the source-IP allowlist and rate-limit.':
        'доверяют для списка разрешённых IP и лимита запросов.',
      'Only add real upstream proxies': 'Добавляйте только реальные вышестоящие прокси',
      '— a spoofable entry lets a client forge its source IP. Empty = trust the direct peer only.':
        '— подставная запись позволит клиенту подделать свой IP. Пусто = доверять только прямому подключению.',
      '+ Add proxy': '+ Добавить прокси',
      'Check for updates': 'Проверять обновления',
      'Let the panel query GitHub Releases for a newer qeli version and show a notice. Off by default; notify-only (never auto-installs).':
        'Разрешить панели запрашивать GitHub Releases на предмет новой версии qeli и показывать уведомление. По умолчанию выключено; только уведомление (никогда не устанавливает самостоятельно).',

      // ── config: logging ──
      'Log timestamp': 'Метка времени в журнале',
      'Shape of the timestamp in front of each line': 'Формат метки времени перед каждой строкой',
      'Line format for server logs: readable text or one JSON object per line':
        'Формат серверного лога: текст или один JSON-объект на строку',
      '10s · ≤60s on error': '10 с · до 60 с при ошибке',
      'This profile is disabled. The configuration can be prepared, but connections will work only after the profile is enabled and the server is restarted.':
        'Профиль выключен. Конфигурацию можно подготовить, но подключение заработает после включения профиля и рестарта сервера.',

      // ── config: profiles / listeners ──
      'Duplicate': 'Дублировать',
      'Duplicate this profile with a fresh port/subnet': 'Дублировать профиль с новым портом/подсетью',
      'Extra listeners': 'Дополнительные слушатели',
      '(same profile on more ports/addresses)': '(тот же профиль на других портах/адресах)',
      'One': 'По одному',
      "per line — the SAME transport as the profile above. All share this profile's TUN / pool / identity / users. (A profile is one transport; use a separate profile for the other.)":
        'в строке — ТОТ ЖЕ транспорт, что у профиля выше. Все используют TUN / пул / идентичность / пользователей этого профиля. (Профиль — это один транспорт; для другого заведите отдельный профиль.)',
      '+ Add listener': '+ Добавить слушателя',

      // ── config: DNS / routes ──
      'Push DNS to clients': 'Передавать DNS клиентам',
      'DNS servers handed to connecting clients (INI': 'DNS-серверы, выдаваемые подключающимся клиентам (INI',
      '). An explicit list works with the proxy off. An empty list uses the proxy if it is enabled.':
        '). Явный список работает и без прокси. Если список пуст, используется DNS-прокси профиля, когда он включён.',
      '+ Add pushed DNS server': '+ Добавить передаваемый DNS-сервер',
      'description (optional)': 'описание (необязательно)',
      'Free-text note for this route. Saved to the config; has no effect on routing.':
        'Произвольная заметка к маршруту. Сохраняется в конфигурацию; на маршрутизацию не влияет.',

      // ── config: AmneziaWG junk ──
      'AmneziaWG junk': 'Мусор AmneziaWG',
      'Prepend': 'Добавлять в начало',
      'junk packets of random length (': 'мусорных пакетов случайной длины (',
      'bytes) before the handshake, mimicking AmneziaWG. The client must set the':
        'байт) перед рукопожатием, имитируя AmneziaWG. Клиент должен задать',
      'same jc': 'тот же jc',
      'or the tunnel will not come up.': 'иначе туннель не поднимется.',
      'jc (junk packet count)': 'jc (число мусорных пакетов)',
      'Number of junk packets (0 = off, max 128). Both ends must use the same value.':
        'Количество мусорных пакетов (0 = выкл., максимум 128). Обе стороны должны использовать одно значение.',
      'jmin (min bytes)': 'jmin (мин. байт)',
      'Smallest junk packet size': 'Наименьший размер мусорного пакета',
      'jmax (max bytes)': 'jmax (макс. байт)',
      'Largest junk packet size (jmin ≤ jmax ≤ 1400)': 'Наибольший размер мусорного пакета (jmin ≤ jmax ≤ 1400)',

      // ── config: obfuscation / stealth (planned-but-inert switches) ──
      'Candidate camouflage hostnames.': 'Кандидаты имён хостов для маскировки.',
      'Not applied yet': 'Пока не применяется',
      '— SNI rotation currently draws from the built-in list in the code, so editing this pool changes nothing at runtime; it is stored for the follow-up that will consume it.':
        '— ротация SNI сейчас берёт значения из встроенного списка в коде, поэтому правка этого пула ничего не меняет в рантайме; он сохраняется для будущей доработки, которая его задействует.',
      '(full REALITY)': '(полноценный REALITY)',
      'not active': 'не активно',
      'Planned — this setting has no effect yet.': 'Запланировано — этот параметр пока ни на что не влияет.',
      'It is parsed and saved, but the transport does not read it: no synthetic HTTP/2 frames are produced. Do not count it as DPI resistance.':
        'Он разбирается и сохраняется, но транспорт его не читает: синтетические кадры HTTP/2 не создаются. Не считайте это защитой от DPI.',
      'Enables the implemented handshake-timing controls. Cipher-suite rotation is not implemented.':
        'Включает реализованные средства изменения тайминга рукопожатия. Ротация шифронаборов не реализована.',
      'Randomize server handshake response timing — applied at runtime':
        'Рандомизировать задержку ответа сервера при рукопожатии — применяется в рантайме',
      'Fill idle gaps with cover traffic at non-periodic (exponential) intervals; replaces the heartbeat beacon. Real packets are not delayed.':
        'Заполнять паузы прикрывающим трафиком через непериодические (экспоненциальные) интервалы; заменяет маяк heartbeat. Реальные пакеты не задерживаются.',

      // ── config: placeholders ──
      '$argon2id$… (empty = keep current password)': '$argon2id$… (пусто = оставить текущий пароль)',
      '203.0.113.4 or 10.0.0.0/8': '203.0.113.4 или 10.0.0.0/8',
      'panel.example.com or panel.example.com:8443': 'panel.example.com или panel.example.com:8443',
      '10.0.0.0/8 or 203.0.113.4': '10.0.0.0/8 или 203.0.113.4',

      // ── dashboard ──
      '· unavailable': '· недоступно',
      'Peer': 'Пир',
      'Drop': 'Потери',
      'metrics sampler unreachable': 'сборщик метрик недоступен',
      'Load overlay': 'Нагрузка',
      'Overlay host CPU % (dashed) and client count (dotted)':
        'Наложить % CPU хоста (пунктир) и число клиентов (точки)',
      'Packets dropped by writer backpressure / rate-limit':
        'Пакеты, отброшенные из-за backpressure записи / ограничения скорости',

      // ── login ──
      'Qeli VPN — Sign in': 'Qeli VPN — Вход',

      // ── notifications ──
      'e.g. prod-eu': 'напр. prod-eu',

      // ── users ──
      'Expiring soon': 'Скоро истекает',
      "Effective: no per-user override → this user gets the profile's advertised routes.":
        'Действует: индивидуальных переопределений нет → пользователь получает маршруты, анонсируемые профилем.',
      'Client subnets': 'Подсети клиента',
      '(iroute — subnets/addresses BEHIND this client; with profile NDP proxy they also become live upstream IPv6 ownership)':
        '(iroute — подсети/адреса ЗА этим клиентом; с NDP proxy профиля они также становятся активной IPv6-зоной ответственности на uplink)',
      '+ Add subnet': '+ Добавить подсеть',
      '192.168.50.0/24 or 2001:db8:50::/64': '192.168.50.0/24 или 2001:db8:50::/64',
      'My VPN': 'Мой VPN',

      // ── browser-tab titles (rendered server-side into <title>) ──
      'Qeli — Dashboard': 'Qeli — Панель',
      'Qeli — Status': 'Qeli — Состояние',
      'Qeli — Users': 'Qeli — Пользователи',
      'Qeli — Configuration': 'Qeli — Конфигурация',
      'Qeli — Client': 'Qeli — Клиент',
      'Qeli — Logs': 'Qeli — Журнал',
      'Qeli — Blocked IPs': 'Qeli — Заблокированные IP',
      'Qeli — Notifications': 'Qeli — Уведомления',
      'Qeli — Quick start': 'Qeli — Быстрый старт',

      // ── restart flow (Apply & Restart) ──
      'Applied — server + panel restarted': 'Применено — сервер и панель перезапущены',
      'Restart sent; panel did not come back in time — check `systemctl status qeli`':
        'Перезапуск отправлен; панель не вернулась вовремя — проверьте `systemctl status qeli`',
      'Applied via worker restart (container — systemctl not available)':
        'Применено через перезапуск воркера (контейнер — systemctl недоступен)',
      'Restart failed': 'Перезапуск не удался',
      'Could not confirm the requested configuration revision.': 'Не удалось подтвердить, что запущена нужная ревизия конфигурации.',
      'The saved configuration changed before restart. Reload and review it before applying.': 'Сохранённая конфигурация изменилась до перезапуска. Обновите её и проверьте перед применением.',

      // ── 0.8.0 roaming / recordizer / dual-stack UI ──
      'Session Roaming': 'Роуминг сессии',
      'Keep one authenticated session and TUN interface while the client changes network or repairs a dead NAT mapping. The same policy applies to TCP and every UDP camouflage mode.':
        'Сохраняет одну аутентифицированную сессию и интерфейс TUN при смене сети клиентом или восстановлении неработающего NAT-сопоставления. Одинаково применяется к TCP и всем режимам маскировки UDP.',
      'Standard server and client builds include roaming. New profiles enable it by default; unsupported or legacy clients negotiate normal reconnect instead.':
        'Стандартные сборки сервера и клиента поддерживают роуминг. В новых профилях он включён по умолчанию; неподдерживаемые и устаревшие клиенты используют обычное переподключение.',
      'Resume grace period': 'Период ожидания восстановления',
      'Seconds to retain an interrupted authenticated session. Range: 1–3600.':
        'Сколько секунд хранить прерванную аутентифицированную сессию. Диапазон: 1–3600.',
      'Maximum orphaned sessions': 'Максимум прерванных сессий',
      'Profile-wide cap for sessions waiting to resume. Range: 1–65536.':
        'Общий для профиля лимит сессий, ожидающих восстановления. Диапазон: 1–65536.',
      'Orphan buffer limit (MiB)': 'Лимит буфера прерванных сессий (МиБ)',
      'Profile-wide memory cap while sessions wait to resume. Range: 4–1024 MiB.':
        'Общий для профиля лимит памяти, пока сессии ожидают восстановления. Диапазон: 4–1024 МиБ.',
      'Clients choose': 'Клиенты выбирают',
      ', or': ', или',
      'in their profile. This server switch only advertises the negotiated capability; unsupported and legacy clients keep their normal reconnect behavior.':
        'в своём профиле. Этот переключатель сервера только объявляет согласуемую возможность; неподдерживаемые и устаревшие клиенты продолжают обычное переподключение.',
      'IPv4 VPN subnet (CIDR)': 'Подсеть VPN IPv4 (CIDR)',
      'Leave the gateway empty and clients use the matching-family profile address: IPv4':
        'Оставьте шлюз пустым, и клиенты используют адрес профиля соответствующего семейства: IPv4',
      ', IPv6': ', IPv6',
      'IPv4 listen address': 'Адрес прослушивания IPv4',
      'Should match the IPv4 VPN gateway': 'Должен совпадать со шлюзом VPN IPv4',
      'Browser-shaped TLS 1.3 on the wire. "Foreign"/prober traffic is transparently proxied to a real HTTPS site; qeli clients are authenticated by short_id, the inner identity proof and the pinned server key.':
        'В сети выглядит как браузерный TLS 1.3. Посторонний трафик и пробы прозрачно перенаправляются на настоящий HTTPS-сайт; клиенты qeli проверяются по short_id, внутреннему доказательству идентичности и закреплённому ключу сервера.',
      'TLS 1.3 outer transport': 'Внешний транспорт TLS 1.3',
      'Run the qeli tunnel inside a TLS 1.3-compatible encrypted session. The borrowed public certificate is camouflage, not a PKI trust anchor: server authentication comes from qeli identity proof plus the pinned server key. Off = fake-TLS directly on the socket.':
        'Запускает туннель qeli внутри совместимой с TLS 1.3 зашифрованной сессии. Заимствованный публичный сертификат служит маскировкой, а не корнем доверия PKI: сервер проверяется доказательством идентичности qeli и закреплённым ключом. Выкл. = fake-TLS непосредственно в сокете.',
      'Requires static session binding and at least one short_id.':
        'Требует статической привязки сессии и хотя бы один short_id.',
      'Send dummy packets in non-Reality modes. Reality/H2 forces qeli heartbeat off; other modes re-roll interval ± jitter after each activity/send.':
        'Отправляет маскирующие пакеты вне режимов Reality. Reality/H2 принудительно отключает heartbeat qeli; в остальных режимах интервал ± джиттер пересчитывается после каждой активности или отправки.',
      'Reality HTTP/2 carrier': 'Носитель Reality HTTP/2',
      'HTTP/2 is used automatically in reality-tls. No additional setting is required.': 'В reality-tls HTTP/2 используется автоматически. Дополнительная настройка не требуется.',
      'PACKET_MUX recordizer': 'Recordizer PACKET_MUX',
      'Use if supported': 'При поддержке клиентом',
      'On a timer': 'С таймером',
      'Without waiting': 'Без ожидания',
      'Without waiting sends ready batches immediately. Delay settings are kept for the timer mode.':
        'Режим «Без ожидания» сразу отправляет готовые группы пакетов. Настройки задержек сохраняются для режима с таймером.',
      'Encrypted record size': 'Размер зашифрованной записи',
      'Choose “Use if supported” for mixed client versions. “Required” accepts clients with PACKET_MUX_V1. Reconnect after applying changes.':
        'Для разных версий клиентов выберите «При поддержке клиентом». Режим «Обязательно» допускает клиентов с PACKET_MUX_V1. После применения изменений переподключите клиентов.',
      'Starts with one stream and scales up to the limit. When off, opens the configured number immediately.':
        'От одного потока до лимита. При выключенном разгоне сразу открывается заданное число.',
      'For TCP buffers, 0 enables OS autotuning. Other values set a fixed buffer size.':
        'Для буферов TCP значение 0 включает автонастройку ОС. Положительные значения задают фиксированный размер.',
      'Transport-independent packet/record boundary masking. The server pushes these values after authentication.':
        'Независимая от транспорта маскировка границ пакетов и записей. Сервер передаёт эти значения после аутентификации.',
      'Batch delay min (ms)': 'Мин. задержка пакета (мс)',
      'Batch mode': 'Режим объединения пакетов',
      'Timed accumulation': 'Накопление с таймером',
      'Low latency ready batches': 'Готовые пачки без ожидания',
      'Low latency sends ready batches without waiting for new packets. Delay values are retained for Timed. Update both cores and reconnect; throughput and traffic timing may change.':
        'Низколатентный режим отправляет готовые пачки без ожидания новых пакетов. Значения задержек сохраняются для режима с таймером. Обновите оба ядра и переподключитесь; скорость и временной рисунок трафика могут измениться.',
      'Batch delay max (ms)': 'Макс. задержка пакета (мс)',
      'Max packets per batch': 'Макс. пакетов в группе',
      'Queue ceiling (bytes)': 'Лимит очереди (байт)',
      'Max payload bytes': 'Макс. полезная нагрузка (байт)',
      '0 = automatic carrier/path-safe budget': '0 = автоматический безопасный для носителя и маршрута бюджет',
      'Small target min ratio': 'Мин. доля малого размера',
      'Small target max ratio': 'Макс. доля малого размера',
      'Full target probability': 'Вероятность полного размера',
      'Inner packet fragmentation': 'Фрагментация внутреннего пакета',
      'Allow one IP packet to cross encrypted-record boundaries. This is different from carrier/handshake fragmentation.':
        'Разрешает одному IP-пакету пересекать границы зашифрованных записей. Это не фрагментация носителя или рукопожатия.',
      'Reassembly timeout (ms)': 'Тайм-аут сборки (мс)',
      'Max inflight packets': 'Макс. пакетов в сборке',
      'Reassembly ceiling (bytes)': 'Лимит памяти сборки (байт)',
      'Max fragments per packet': 'Макс. фрагментов на пакет',
      'Use Prefer during migration. Required rejects clients whose core does not advertise PACKET_MUX_V1. Session reconnect is required after a change.':
        'При переходе используйте «Предпочитать». «Обязательно» отклоняет клиенты, ядро которых не объявляет PACKET_MUX_V1. После изменения требуется переподключение сессии.',
      'Wrap UDP packets in shallow QUIC-shaped compatibility headers; this is not genuine QUIC or HTTP/3':
        'Оборачивает UDP-пакеты в упрощённые заголовки, похожие на QUIC; это не настоящий QUIC или HTTP/3',
      'Session roaming': 'Роуминг сессии',
      'Authenticated worker-lifetime outcomes. Counters reset when the data-plane worker restarts.':
        'Результаты аутентифицированного роуминга за время работы процесса. Счётчики сбрасываются при перезапуске обработчика данных.',
      'runtime unavailable': 'нет данных процесса',
      'enabled profiles': 'включённых профилей',
      'commits / attempts': 'переносы / попытки',
      'failed / grace expired': 'ошибки / истёк период',
      'pending paths': 'ожидающие пути',
      'commits': 'переносов',
      'failed': 'ошибок',
      'pending': 'ожидает',
      'IPv4 address / pool': 'Адрес / пул IPv4',
      'IPv6 address / pool': 'Адрес / пул IPv6',
      'IPv6 forwarding': 'Маршрутизация IPv6',
      'DNS listen IPv6': 'Прослушивание DNS IPv6',

      // ── JS-built toasts / dialogs (wrapped in qeliT() at the call site) ──
      'Copied': 'Скопировано',
      'Profile revision unavailable. Reload before deleting.': 'Ревизия профиля недоступна. Обновите список перед удалением.',
      'Saved "{}"': 'Профиль «{}» сохранён',
      'Saved "{}". Disconnect and Connect to apply changes.':
        'Профиль «{}» сохранён. Для применения изменений отключите его и подключите снова.',
      'Link copied': 'Ссылка скопирована',
      'Network error:': 'Сетевая ошибка:',
      'Failed to load config:': 'Не удалось загрузить конфигурацию:',
      'Failed to load users:': 'Не удалось загрузить пользователей:',
      'Save failed:': 'Не удалось сохранить:',
      'Test failed:': 'Не удалось выполнить проверку:',
      'Restart failed:': 'Не удалось перезапустить:',
      'restore failed:': 'не удалось восстановить:',
      'Quick start failed:': 'Быстрый старт не удался:',
      'Remove profile "': 'Удалить профиль "',
      '— run `systemctl restart qeli` manually (non-root service needs the polkit rule)':
        '— выполните `systemctl restart qeli` вручную (для сервиса без root нужно правило polkit)',
    },
  };

  const STORAGE_KEY = 'qeli_lang';
  const ATTRS = ['placeholder', 'title', 'aria-label', 'data-label', 'alt'];
  const origText = new WeakMap(); // text node -> original EN string
  let lang = 'en';
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (LANGS.some(language => language.code === stored)) lang = stored;
  } catch {}
  let locale = null;
  document.addEventListener('alpine:init', () => {
    locale = window.Alpine.reactive({ lang });
  });
  const activeLocale = () => locale?.lang ?? lang;
  let observer = null;
  let scheduled = false;
  let origTitle = null; // untranslated document.title, stashed on first apply()
  let renderedTitle = null;
  const pendingNodes = new Set(), pendingAttrs = new Set();

  function tr(en, includeDetails = true) {
    const code = activeLocale();
    const d = DICT[code];
    if (!d || typeof en !== 'string') return en;
    const text = en.trim();
    if (!text) return en;
    const key = text.replace(/\s+/g, ' ');
    if (Object.hasOwn(d, text)) return en.replace(text, () => d[text]);
    if (Object.hasOwn(d, key)) return en.replace(text, () => d[key]);
    const pats = PATTERNS[code];
    if (pats) {
      for (const [re, rep] of pats) {
        if (!includeDetails && typeof rep === 'function') continue;
        if (re.test(text)) return en.replace(text, () => text.replace(re, rep));
        if (key !== text && re.test(key)) return en.replace(text, () => key.replace(re, rep));
      }
    }
    return en;
  }

  function processText(node) {
    const p = node.parentNode;
    if (!p) return;
    const tag = p.nodeName;
    if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'TEXTAREA') return;
    // Select options with an explicit value are presentation labels and are safe
    // to translate. Options without one may use their text as the submitted
    // config value, so translating those would change behaviour. Runtime profile
    // names opt out explicitly even after Alpine reflects :value into the DOM.
    if ((p.closest && p.closest('[data-i18n-skip]')) ||
        (tag === 'OPTION' && !p.hasAttribute('value'))) return;
    if (!origText.has(node)) {
      if (!node.nodeValue || !node.nodeValue.trim()) return;
      origText.set(node, node.nodeValue);
    }
    const en = origText.get(node);
    const want = lang === 'en' ? en : tr(en);
    if (node.nodeValue !== want) node.nodeValue = want;
  }

  function processAttrs(el) {
    if (!el.hasAttribute) return;
    for (const a of ATTRS) {
      if (!el.hasAttribute(a) || el.hasAttribute(':' + a) || el.hasAttribute('x-bind:' + a)) continue;
      const stash = 'data-i18n-' + a;
      let en = el.getAttribute(stash);
      if (en === null) {
        en = el.getAttribute(a);
        el.setAttribute(stash, en);
      }
      const want = lang === 'en' ? en : tr(en);
      if (el.getAttribute(a) !== want) el.setAttribute(a, want);
    }
  }

  function walk(root) {
    if (root.nodeType === Node.TEXT_NODE) { processText(root); return; }
    if (root.nodeType !== Node.ELEMENT_NODE && root.nodeType !== Node.DOCUMENT_NODE) return;
    const tw = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    const nodes = [];
    let n;
    while ((n = tw.nextNode())) nodes.push(n);
    nodes.forEach(processText);
    if (root.querySelectorAll) root.querySelectorAll(ATTRS.map(name => '[' + name + ']').join(',')).forEach(processAttrs);
    if (root.nodeType === Node.ELEMENT_NODE) processAttrs(root);
  }

  let selectMeasureContext = null;

  function fitSelects(root) {
    if (!root.querySelectorAll || typeof window.getComputedStyle !== 'function') return;
    const selects = Array.from(root.querySelectorAll('select.inp-fit, select[data-select-fit]'));
    if (root.matches?.('select.inp-fit, select[data-select-fit]')) selects.unshift(root);
    if (!selects.length) return;
    if (!selectMeasureContext) {
      const canvas = document.createElement('canvas');
      selectMeasureContext = canvas.getContext('2d');
    }
    if (!selectMeasureContext) return;

    selects.forEach((select) => {
      const style = window.getComputedStyle(select);
      selectMeasureContext.font = style.font ||
        [style.fontStyle, style.fontWeight, style.fontSize, style.fontFamily].join(' ');
      const letterSpacing = Number.parseFloat(style.letterSpacing) || 0;
      let longest = 0;
      Array.from(select.options).forEach((option) => {
        const text = (option.textContent || '').trim();
        const measured = selectMeasureContext.measureText(text).width +
          Math.max(0, text.length - 1) * letterSpacing;
        if (measured > longest) longest = measured;
      });
      const chrome =
        (Number.parseFloat(style.paddingLeft) || 0) +
        (Number.parseFloat(style.paddingRight) || 0) +
        (Number.parseFloat(style.borderLeftWidth) || 0) +
        (Number.parseFloat(style.borderRightWidth) || 0);
      const width = Math.ceil(longest + chrome + 2);
      select.style.setProperty('--qeli-select-fit-width', String(width) + 'px');
    });
  }

  function apply() {
    if (!observer) return;
    document.documentElement.lang = lang;
    // <title> lives in <head>, which the body walker never reaches — translate the
    // browser-tab title here against the same dictionary (keys are the rendered
    // strings, e.g. 'Qeli — Dashboard').
    if (origTitle === null || document.title !== renderedTitle) origTitle = document.title || '';
    if (origTitle) {
      const wantTitle = lang === 'en' ? origTitle : tr(origTitle);
      if (document.title !== wantTitle) document.title = wantTitle;
      renderedTitle = wantTitle;
    }
    observer.disconnect();
    try {
      syncLanguageButtons();
      walk(document.body);
      fitSelects(document);
      pendingNodes.clear(); pendingAttrs.clear();
    } finally {
      observer.observe(document.body, {
        childList: true, subtree: true, characterData: true,
        attributes: true, attributeFilter: ATTRS,
      });
    }
  }

  function flush() {
    if (!observer) return;
    const roots = new Set([...pendingNodes].filter(node => node.isConnected));
    const attrs = [...pendingAttrs].filter(node => node.isConnected);
    pendingNodes.clear(); pendingAttrs.clear();
    observer.disconnect();
    try {
      const fitted = new Set();
      const fitAffected = node => {
        const element = node.nodeType === Node.ELEMENT_NODE ? node : node.parentElement;
        const select = element?.closest?.('select.inp-fit, select[data-select-fit]');
        if (select) fitted.add(select);
        element?.querySelectorAll?.('select.inp-fit, select[data-select-fit]').forEach(s => fitted.add(s));
      };
      for (const root of roots) {
        let parent = root.parentNode, covered = false;
        while (parent) {
          if (roots.has(parent)) { covered = true; break; }
          parent = parent.parentNode;
        }
        if (covered) continue;
        walk(root);
        fitAffected(root);
      }
      for (const element of attrs) { processAttrs(element); fitAffected(element); }
      for (const select of fitted) fitSelects(select);
    } finally {
      observer.observe(document.body, {
        childList:true, subtree:true, characterData:true, attributes:true, attributeFilter:ATTRS,
      });
    }
  }
  function schedule(records = []) {
    for (const record of records) {
      if (record.type === 'characterData') {
        origText.delete(record.target);
        if (!record.target.parentElement?.closest?.('[data-i18n-skip]')) pendingNodes.add(record.target);
      } else if (record.type === 'attributes') {
        // Explicit dynamic attributes are translated by their component owner.
        if (!record.target.hasAttribute(':' + record.attributeName) && !record.target.hasAttribute('x-bind:' + record.attributeName)) {
          record.target.removeAttribute('data-i18n-' + record.attributeName);
          pendingAttrs.add(record.target);
        }
      } else {
        // Translate only new DOM, never the entire dashboard or a 1000-line journal.
        for (const node of record.addedNodes) {
          const element = node.nodeType === Node.ELEMENT_NODE ? node : node.parentElement;
          if (!element?.closest?.('[data-i18n-skip]')) pendingNodes.add(node);
        }
        const select = record.target.closest?.('select.inp-fit, select[data-select-fit]');
        if (select) pendingNodes.add(select);
      }
    }
    if (!pendingNodes.size && !pendingAttrs.size) return;
    if (scheduled) return;
    scheduled = true;
    requestAnimationFrame(() => { scheduled = false; flush(); });
  }

  function syncLanguageButtons() {
    document.querySelectorAll('[data-qeli-language]').forEach(button => {
      button.setAttribute('aria-pressed', String(button.dataset.qeliLanguage === lang));
    });
  }

  function populateLanguageButtons() {
    document.querySelectorAll('[data-qeli-language-controls]').forEach(group => {
      group.innerHTML = '';
      for (const language of LANGS) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'dui-btn dui-btn-sm dui-btn-ghost sidebar-choice sidebar-language-choice';
        button.dataset.qeliLanguage = language.code;
        button.setAttribute('data-i18n-skip', '');
        button.lang = language.code;
        button.textContent = language.code.toUpperCase();
        button.setAttribute('aria-label', language.name);
        button.title = language.name;
        button.addEventListener('click', () => window.setQeliLang(language.code));
        group.appendChild(button);
      }
    });
  }

  window.QELI_LANGS = LANGS;
  window.qeliLang = activeLocale;
  // Translate a string from JS (e.g. confirm()/alert() text the DOM walker can't
  // reach). Falls back to the input for an unknown key or English.
  window.qeliT = (en) => tr(en);
  // Same, for a string carrying values: translate the TEMPLATE (which is the dictionary
  // key), then substitute. Composing the sentence first and translating afterwards cannot
  // work — `Delete user "bob"?` matches no key, so the text silently stayed English while
  // the title next to it was translated. Placeholders are `{}`, filled left to right.
  //   qeliTf('Delete user "{}"?', name)
  window.qeliTf = (en, ...args) => {
    let i = 0;
    return tr(en).replace(/\{\}/g, () => (i < args.length ? String(args[i++]) : '{}'));
  };
  window.setQeliLang = function (code) {
    if (!LANGS.some(language => language.code === code)) return;
    lang = code;
    if (locale) locale.lang = code;
    try { localStorage.setItem(STORAGE_KEY, code); } catch (e) {}
    apply();
    if (typeof window.dispatchEvent === 'function' && typeof CustomEvent === 'function') window.dispatchEvent(new CustomEvent('qeli-language-change', {detail:{code}}));
  };

  // Drop the anti-FOUC guard set by the inline <head> script (no-op on English,
  // where nothing was hidden).
  function reveal() {
    try {
      document.documentElement.style.visibility = '';
    } catch (e) {}
  }

  function start() {
    populateLanguageButtons();
    observer = new MutationObserver(records => schedule(records));
    apply();
    // Re-translate once more after Alpine's initial x-text/x-for render lands,
    // then reveal — so the page is shown already localized, never in English.
    if (typeof requestAnimationFrame === 'function') {
      requestAnimationFrame(() => {
        apply();
        reveal();
      });
      if (document.fonts && document.fonts.ready) {
        document.fonts.ready.then(() => fitSelects(document));
      }
    } else {
      reveal();
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();
