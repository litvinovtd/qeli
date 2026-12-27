use super::{
    backup, client, config, control, hash, identity, logs, notify, offices, share, status, system,
    transport, usage, users,
};
use crate::server::ServerState;
use axum::routing::{on, MethodFilter};
use axum::{Json, Router};
use serde::Serialize;
use serde_json::{json, Value};
use std::sync::Arc;

// Every public method is registered and described by this list.
macro_rules! endpoints {
    ($consumer:ident) => {
        $consumer! {
            GET "/methods" => methods, "List the published API methods.", "Список опубликованных методов API.";
            GET "/ready" => status::ready, "Check the VPN worker and all enabled listeners. Returns 503 until ready.", "Проверить обработчик и готовность всех включённых профилей VPN. Возвращает 503 до готовности.";
            GET "/status" => status::status, "Read the version, worker health, profiles and connection count.", "Версия, состояние VPN-процесса, профили и число подключений.";
            GET "/system" => system::get_system, "Read host system information.", "Сведения о системе сервера.";
            GET "/metrics" => system::get_metrics, "Read host and tunnel metrics.", "Метрики сервера и туннелей.";
            GET "/statistics/users" => system::statistics_users, "Read recorded traffic by user or period.", "Статистика трафика по пользователям или периодам.";
            GET "/statistics/users/export" => system::statistics_users_export, "Export user statistics as CSV in JSON.", "Выгрузка статистики пользователей: CSV в JSON.";
            GET "/statistics/profiles" => system::statistics_profiles, "Read completed sessions by profile or period.", "Статистика завершённых сессий по профилям или периодам.";
            GET "/statistics/profiles/export" => system::statistics_profiles_export, "Export profile statistics as CSV in JSON.", "Выгрузка статистики профилей: CSV в JSON.";
            GET "/statistics/sessions/{username}" => system::statistics_sessions, "Read a user's completed sessions and optional traffic history.", "Завершённые сессии пользователя и, по запросу, история трафика.";
            GET "/transport/health" => transport::health, "Read transport health and diagnostics.", "Состояние и диагностика транспортов.";
            GET "/transport/tcp" => transport::tcp_diagnostics, "Read socket diagnostics for an active TCP session. Query: profile, session.", "Диагностика сокетов активной TCP-сессии. Параметры profile, session.";
            POST "/transport/office-routes/preview" => offices::preview, "Preview routes between gateway subnets. JSON: profile, gateways. Returns a revision for apply.", "Предпросмотр маршрутов между подсетями шлюзов. JSON: profile, gateways. Возвращает ревизию для применения.";
            POST "/transport/office-routes/apply" => offices::apply, "Apply a previously previewed route plan. JSON: profile, gateways, expected_revision.", "Применить проверенный план маршрутов. JSON: profile, gateways, expected_revision.";
            GET "/transport/peers" => transport::peers, "Read Direct Peer connection state. Use ?profile=NAME.", "Состояние прямых подключений Direct Peer. Укажите ?profile=NAME.";
            POST "/transport/peers" => transport::pause_peer_pair, "Pause a Direct Peer pair. JSON: profile, first, second, seconds.", "Приостановить прямое соединение пары. JSON: profile, first, second, seconds.";
            GET "/clients" => status::clients, "List active clients. Optional query: profile, search, sort, page, per_page.", "Активные подключения. Необязательные параметры: profile, search, sort, page, per_page.";
            POST "/clients/{username}/kick" => status::kick_client, "End sessions. Set profile to target one profile, or omit it for all. Set reconnect_allowed to true to permit automatic reconnect (default: false).", "Завершить сессии. Укажите profile для одного профиля или опустите его для всех. Передайте reconnect_allowed: true, чтобы разрешить автопереподключение (по умолчанию false).";
            POST "/clients/{username}/bandwidth" => status::set_bandwidth, "Save the account bandwidth cap and apply it to all live sessions. Send an explicit integer mbps, or 0 to inherit the group limit. Optional profile identifies the originating profile.", "Сохранить лимит скорости учётной записи и применить его ко всем активным сессиям. Передайте целое mbps или 0 для наследования лимита группы. Параметр profile указывает исходный профиль.";
            GET "/usage" => usage::get_usage, "Read user traffic usage and quotas.", "Расход трафика и квоты пользователей.";
            POST "/usage/{username}/limit" => usage::set_limit, "Change the traffic quota or expiry. JSON: data_limit_gb, expire_at (Unix seconds or null).", "Изменить квоту трафика или срок действия. JSON: data_limit_gb, expire_at (Unix-время или null).";
            POST "/usage/{username}/reset" => usage::reset_usage, "Reset a user's lifetime traffic counter.", "Обнулить накопленный счётчик трафика пользователя.";
            GET "/blocked" => status::blocked, "List IP addresses blocked by the panel and VPN worker.", "IP-адреса, заблокированные панелью и VPN-процессом.";
            POST "/blocked/{ip}/unblock" => status::unblock, "Unblock one IP address. Query: surface=panel or surface=vpn.", "Разблокировать IP-адрес. Параметр запроса: surface=panel или surface=vpn.";
            POST "/blocked/clear" => status::unblock_all, "Clear the blocked IP list for the specified surface.", "Очистить список заблокированных IP для выбранной службы.";
            GET "/blocked/settings" => status::blocked_settings, "Read the login lockout policy and its revision.", "Настройки блокировки попыток входа и ревизия.";
            POST "/blocked/settings" => status::set_blocked_settings, "Update the login lockout policy using expected_revision.", "Изменить настройки блокировки попыток входа с expected_revision.";
            GET "/users" => users::list_users, "List VPN users and groups. Optional query: page, per_page.", "Список пользователей VPN и групп. Необязательные параметры: page, per_page.";
            POST "/users" => users::create_user, "Create a VPN user. JSON includes username and password.", "Создать пользователя VPN. В JSON передаются username и password.";
            GET "/users/{username}" => users::get_user, "Read one VPN user and its revision.", "Сведения о пользователе VPN и ревизия.";
            PUT "/users/{username}" => users::update_user, "Update supplied attributes. Optional expected_revision enables a conditional write.", "Обновить переданные поля. Необязательный expected_revision включает проверку ревизии.";
            DELETE "/users/{username}" => users::delete_user, "Delete a VPN user. Optional X-Qeli-Revision enables a conditional delete.", "Удалить пользователя VPN. Необязательный X-Qeli-Revision включает проверку ревизии.";
            POST "/users/{username}/enable" => users::enable_user, "Enable a VPN user.", "Включить пользователя VPN.";
            POST "/users/{username}/disable" => users::disable_user, "Disable a VPN user.", "Отключить пользователя VPN.";
            POST "/users/{username}/bandwidth" => users::set_user_bandwidth, "Save a user's bandwidth settings.", "Сохранить настройки скорости пользователя.";
            GET "/users/{username}/peer-policy" => users::peer_policy, "Read the saved and effective Direct Peer policy.", "Сохранённая и действующая политика Direct Peer.";
            GET "/groups" => users::list_groups, "List VPN group templates.", "Список шаблонов групп VPN.";
            PUT "/groups/{name}" => users::upsert_group, "Create or update a VPN group template.", "Создать или обновить шаблон группы VPN.";
            DELETE "/groups/{name}" => users::delete_group, "Delete a VPN group template.", "Удалить шаблон группы VPN.";
            GET "/config" => config::get_config, "Read structured configuration and its revision.", "Прочитать структурированную конфигурацию и её ревизию.";
            PUT "/config" => config::put_config, "Save structured settings. JSON: config and expected_revision. Apply separately.", "Сохранить настройки. JSON: config и expected_revision. Применение выполняется отдельно.";
            GET "/config/defaults" => config::get_config_defaults, "Read the server's default profile template.", "Шаблон профиля по умолчанию.";
            GET "/config/quickstart/{mode}" => config::get_quickstart_profile, "Preview a Quick Start profile.", "Предпросмотр профиля быстрого старта.";
            POST "/config/quickstart/{mode}" => config::apply_quickstart_profile, "Save a Quick Start profile. Apply separately.", "Сохранить профиль быстрого старта. Применяется отдельным действием.";
            GET "/config/raw" => config::get_config_raw, "Read INI text with secrets masked and the current revision.", "INI с замаскированными секретами и текущая ревизия.";
            PUT "/config/raw" => config::put_config_raw, "Save INI while keeping comments. JSON: raw and expected_revision.", "Сохранить INI с комментариями. JSON: raw и expected_revision.";
            GET "/config/history" => config::list_config_history, "List configuration rollback snapshots.", "Список снимков для отката конфигурации.";
            POST "/config/history/{id}/restore" => config::restore_config_history, "Restore a snapshot. JSON: expected_revision. Apply separately.", "Восстановить снимок. JSON: expected_revision. Применение выполняется отдельно.";
            POST "/server/restart" => control::restart, "Request a VPN worker restart. Check readiness with GET /ready.", "Запросить перезапуск VPN-процесса. Проверить готовность через GET /ready.";
            POST "/server/full-restart" => control::full_restart, "Request a full Qeli restart on supported installations.", "Запросить полный перезапуск Qeli на поддерживаемой установке.";
            GET "/logs" => logs::get_logs, "Read recent server log entries.", "Последние записи журнала сервера.";
            GET "/logs/operations" => crate::web::audit::list, "Read recent administrator operation audit entries.", "Последние записи журнала действий администратора.";
            GET "/identity" => identity::list_identity, "List profile identity public keys.", "Публичные ключи профилей сервера.";
            POST "/identity/{profile}/rotate" => identity::rotate_identity, "Rotate the profile identity. Existing clients must update the pinned key.", "Перевыпустить ключ профиля. Подключавшимся клиентам потребуется обновить закреплённый ключ.";
            POST "/share" => share::share_link, "Create a connection link for a user and profile. Treat the response as a VPN credential.", "Создать ссылку подключения для пользователя и профиля. Ответ содержит данные доступа к VPN.";
            POST "/hash-password" => hash::hash_password, "Create an Argon2id hash for a password.", "Вычислить хеш Argon2id для пароля.";
            GET "/notify" => notify::get_notify, "Read configured notification channels and events.", "Настройки каналов и событий уведомлений.";
            GET "/notify/deliveries" => notify::delivery_status, "Read recent Telegram and webhook delivery outcomes.", "Последние результаты доставки Telegram и webhook.";
            PUT "/notify" => notify::put_notify, "Save notification settings using expected_revision.", "Сохранить настройки уведомлений с expected_revision.";
            POST "/notify/test" => notify::test_notify, "Send a test notification to the chosen channel.", "Отправить тестовое уведомление в выбранный канал.";
            GET "/backup" => backup::download_backup, "Download a gzip-compressed configuration archive.", "Скачать архив конфигурации в формате tar.gz.";
            POST "/restore" => backup::restore_backup, "Restore a configuration archive. Send the tar.gz bytes. Query: exact=true additionally removes files absent from the archive.", "Восстановить конфигурацию из tar.gz. Параметр exact=true также удаляет файлы, которых нет в архиве.";
            GET "/client/profiles" => client::list_profiles, "List outgoing tunnel profiles and their current state.", "Исходящие туннели и их текущее состояние.";
            POST "/client/profiles" => client::save_profile, "Save an outgoing tunnel profile.", "Сохранить профиль исходящего туннеля.";
            POST "/client/import" => client::import_link, "Import a Qeli connection link as an outgoing tunnel profile.", "Импортировать ссылку Qeli в профиль исходящего туннеля.";
            POST "/client/preview" => client::preview_profile, "Preview the outgoing tunnel configuration without saving it.", "Предпросмотр конфигурации исходящего туннеля перед сохранением.";
            GET "/client/profiles/{name}" => client::get_profile, "Read an outgoing tunnel profile.", "Настройки исходящего туннеля.";
            DELETE "/client/profiles/{name}" => client::delete_profile, "Delete an outgoing tunnel profile. Requires X-Qeli-Revision.", "Удалить профиль исходящего туннеля. Требуется X-Qeli-Revision.";
            POST "/client/profiles/{name}/connect" => client::connect, "Start an outgoing tunnel profile.", "Подключить исходящий туннель.";
            POST "/client/profiles/{name}/disconnect" => client::disconnect, "Stop an outgoing tunnel profile.", "Отключить исходящий туннель.";
            GET "/client/profiles/{name}/log" => client::get_profile_log, "Read recent outgoing tunnel log entries.", "Последние события в журнале исходящего туннеля.";
            GET "/client/profiles/{name}/log/download" => client::download_profile_log, "Download the local log for an outgoing tunnel profile.", "Скачать локальный журнал исходящего туннеля.";
        }
    };
}

macro_rules! build_routes {
    ($($method:ident $path:literal => $handler:path, $en:literal, $ru:literal;)*) => {
        Router::new()$(.route($path, on(MethodFilter::$method, $handler)))*
    };
}

pub(in crate::web) fn routes() -> Router<Arc<ServerState>> {
    endpoints!(build_routes)
}

#[derive(Serialize)]
struct ApiMethod {
    method: &'static str,
    path: &'static str,
    en: &'static str,
    ru: &'static str,
    required_scope: &'static str,
}

macro_rules! catalog {
    ($($method:ident $path:literal => $handler:path, $en:literal, $ru:literal;)*) => {
        &[$(ApiMethod { method: stringify!($method), path: concat!("/api/v1", $path), en: $en, ru: $ru,
            required_scope: crate::web::api_access::required_scope(&axum::http::Method::$method, $path) }),*]
    };
}

pub(in crate::web) async fn methods() -> Json<Value> {
    let methods: &[ApiMethod] = endpoints!(catalog);
    Json(json!({"ok": true, "version": 1, "methods": methods}))
}
