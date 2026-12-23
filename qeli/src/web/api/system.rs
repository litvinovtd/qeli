use crate::server::statistics::{period_resolution, Settings};
use crate::server::web::auth::{self, AuthError};
use crate::server::ServerState;
use axum::extract::{Path, Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

static HISTORY_IO: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

#[derive(Deserialize, Default)]
pub struct MetricsQuery {
    period: Option<u64>,
}

/// Latest host + tunnel snapshot: CPU/RAM/load/disk/uptime, the worker process's
/// own CPU/RSS, host NIC throughput, socket counts, and the live tunnel rate.
/// Served straight from the supervisor's 1 Hz sampler — no per-request /proc work.
pub async fn get_system(
    State(state): State<Arc<ServerState>>,
    _guard: auth::MetricsGuard,
) -> Result<Json<Value>, AuthError> {
    Ok(Json(state.metrics.latest_json().await))
}

/// Throughput / CPU / mem history ring buffer (1 s resolution, last 5 min) that
/// the dashboard renders as the live network-load chart.
pub async fn get_metrics(
    State(state): State<Arc<ServerState>>,
    _guard: auth::MetricsGuard,
    Query(query): Query<MetricsQuery>,
) -> Result<Json<Value>, AuthError> {
    let period = query.period.unwrap_or(300);
    if period == 300 {
        return Ok(Json(state.metrics.history_json().await));
    }
    if period_resolution(period).is_none() {
        return Ok(Json(
            json!({"ok":false,"error":"Unsupported history period"}),
        ));
    }
    let Ok(permit) = HISTORY_IO.try_acquire() else {
        return Ok(Json(
            json!({"ok":false,"error":"Statistics history is busy"}),
        ));
    };
    let stats = state.metrics.statistics.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        stats.history(period, crate::server::usage::now_unix().max(0) as u64)
    })
    .await;
    Ok(Json(match result {
        Ok(Ok(value)) => value,
        _ => json!({"ok":false,"error":"Statistics history unavailable"}),
    }))
}

/// Panel-only administrative settings; API v1 monitoring tokens have no write
/// route for this. CSRF protection is inherited from the panel API router.
pub async fn statistics_settings(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
) -> Result<Json<Value>, AuthError> {
    let Ok(permit) = HISTORY_IO.try_acquire() else {
        return Ok(Json(
            json!({"ok":false,"error":"Statistics history is busy"}),
        ));
    };
    let stats = state.metrics.statistics.clone();
    Ok(Json(
        match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            stats.status()
        })
        .await
        {
            Ok(Ok(value)) => value,
            _ => json!({"ok":false,"error":"Statistics settings unavailable"}),
        },
    ))
}

pub async fn save_statistics_settings(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Json(settings): Json<Settings>,
) -> Result<Json<Value>, AuthError> {
    let Ok(permit) = HISTORY_IO.try_acquire() else {
        return Ok(Json(
            json!({"ok":false,"error":"Statistics history is busy"}),
        ));
    };
    let stats = state.metrics.statistics.clone();
    Ok(Json(
        match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            stats.save(settings)
        })
        .await
        {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => {
                log::warn!("Statistics settings not saved: {error}");
                json!({"ok":false,"error":"Could not save statistics settings"})
            }
            Err(_) => json!({"ok":false,"error":"Statistics settings unavailable"}),
        },
    ))
}

#[derive(Deserialize, Default)]
pub struct SessionHistoryQuery {
    since: Option<u64>,
    until: Option<u64>,
    limit: Option<u32>,
    offset: Option<u32>,
    traffic: Option<bool>,
}

pub async fn statistics_sessions(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Path(username): Path<String>,
    Query(q): Query<SessionHistoryQuery>,
) -> Result<Json<Value>, AuthError> {
    if !crate::util::is_valid_ident(&username) {
        return Ok(Json(json!({"ok":false,"error":"Invalid user name"})));
    }
    let account = match super::current_config_and_users(&state).await {
        Ok((_, db)) => db
            .users
            .iter()
            .find(|user| user.username == username)
            .map(|user| user.usage_account_key().into_owned()),
        Err(_) => {
            return Ok(Json(
                json!({"ok":false,"error":"Current users unavailable"}),
            ))
        }
    };
    let Some(account) = account else {
        return Ok(Json(json!({"ok":false,"error":"User not found"})));
    };
    let Ok(permit) = HISTORY_IO.try_acquire() else {
        return Ok(Json(
            json!({"ok":false,"error":"Statistics history is busy"}),
        ));
    };
    let stats = state.metrics.statistics.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let since=q.since.unwrap_or(0);
        let until=q.until.unwrap_or(crate::server::usage::now_unix().max(0) as u64);
        let mut value=stats.session_history(
            &account,
            since,
            until,
            q.limit.unwrap_or(50),
            q.offset.unwrap_or(0),
        )?;
        if q.traffic == Some(true) {
            value["traffic"]=stats.user_traffic_history(&account,since,until)?;
        }
        Ok::<Value,anyhow::Error>(value)
    })
    .await;
    Ok(Json(match result {
        Ok(Ok(value)) => value,
        _ => json!({"ok":false,"error":"Session history unavailable or invalid range"}),
    }))
}
