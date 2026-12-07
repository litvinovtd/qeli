use super::{config, control, logs, status, system, transport, usage, users};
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
            GET "/status" => status::status, "Read the version, worker health, profiles and connection count.", "Версия, состояние VPN-процесса, профили и число подключений.";
            GET "/system" => system::get_system, "Read host system information.", "Сведения о системе сервера.";
            GET "/metrics" => system::get_metrics, "Read host and tunnel metrics.", "Метрики сервера и туннелей.";
            GET "/transport/health" => transport::health, "Read transport health and diagnostics.", "Состояние и диагностика транспортов.";
            GET "/transport/peers" => transport::peers, "Read Direct Peer connection state.", "Состояние прямых подключений Direct Peer.";
            GET "/clients" => status::clients, "List active clients. Optional query: profile.", "Активные подключения. Необязательный параметр: profile.";
            POST "/clients/{username}/kick" => status::kick_client, "Disconnect a user. JSON: optional profile.", "Отключить пользователя. В JSON можно указать profile.";
            POST "/clients/{username}/bandwidth" => status::set_bandwidth, "Set a live bandwidth override. JSON: mbps, optional profile.", "Задать временный лимит скорости. JSON: mbps, необязательный profile.";
            GET "/usage" => usage::get_usage, "Read user traffic usage and quotas.", "Расход трафика и квоты пользователей.";
            GET "/users" => users::list_users, "List VPN users and groups.", "Список пользователей VPN и групп.";
            POST "/users" => users::create_user, "Create a VPN user. JSON includes username and password.", "Создать пользователя VPN. В JSON передаются username и password.";
            GET "/users/{username}" => users::get_user, "Read one VPN user.", "Сведения о пользователе VPN.";
            PUT "/users/{username}" => users::update_user, "Update the supplied attributes of a VPN user.", "Обновить переданные поля пользователя VPN.";
            DELETE "/users/{username}" => users::delete_user, "Delete a VPN user.", "Удалить пользователя VPN.";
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
            GET "/config/raw" => config::get_config_raw, "Read INI text with secrets masked and the current revision.", "INI с замаскированными секретами и текущая ревизия.";
            PUT "/config/raw" => config::put_config_raw, "Save INI while keeping comments. JSON: raw and expected_revision.", "Сохранить INI с комментариями. JSON: raw и expected_revision.";
            GET "/config/history" => config::list_config_history, "List configuration rollback snapshots.", "Список снимков для отката конфигурации.";
            POST "/config/history/{id}/restore" => config::restore_config_history, "Restore a snapshot. JSON: expected_revision. Apply separately.", "Восстановить снимок. JSON: expected_revision. Применение выполняется отдельно.";
            POST "/server/restart" => control::restart, "Request a VPN worker restart. Check readiness with GET /status.", "Запросить перезапуск VPN-процесса. Проверить готовность через GET /status.";
            POST "/server/full-restart" => control::full_restart, "Request a full Qeli restart on supported installations.", "Запросить полный перезапуск Qeli на поддерживаемой установке.";
            GET "/logs" => logs::get_logs, "Read recent server log entries.", "Последние записи журнала сервера.";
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
}

macro_rules! catalog {
    ($($method:ident $path:literal => $handler:path, $en:literal, $ru:literal;)*) => {
        &[$(ApiMethod { method: stringify!($method), path: concat!("/api/v1", $path), en: $en, ru: $ru }),*]
    };
}

pub(in crate::web) async fn methods() -> Json<Value> {
    let methods: &[ApiMethod] = endpoints!(catalog);
    Json(json!({"ok": true, "version": 1, "methods": methods}))
}
