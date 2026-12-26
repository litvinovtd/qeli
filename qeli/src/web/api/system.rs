use crate::server::statistics::user_overview::{HistoryWindow, OverviewQuery};
use crate::server::statistics::{period_resolution, SessionFilter, Settings};
use crate::server::web::auth::{self, AuthError};
use crate::server::ServerState;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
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
    headers: HeaderMap,
    Json(settings): Json<Settings>,
) -> Result<Json<Value>, AuthError> {
    let Some(revision) = headers
        .get("x-qeli-revision")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
    else {
        return Ok(Json(
            json!({"ok":false,"kind":"statistics_revision_required","error":"Statistics settings revision required. Reload before saving."}),
        ));
    };
    let Ok(permit) = HISTORY_IO.try_acquire() else {
        return Ok(Json(
            json!({"ok":false,"error":"Statistics history is busy"}),
        ));
    };
    let stats = state.metrics.statistics.clone();
    Ok(Json(
        match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            stats.save(settings, revision)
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
    days: Option<u64>,
    limit: Option<u32>,
    offset: Option<u32>,
    profile: Option<String>,
    duration: Option<String>,
    sort: Option<String>,
    traffic: Option<bool>,
    rollup: Option<bool>,
    calendar: Option<bool>,
    utc_offset_minutes: Option<i16>,
}

/// One bounded aggregation for all current account incarnations, not a series
/// of per-user requests. Historical accounting remains strictly read-only.
pub async fn statistics_users(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Query(query): Query<OverviewQuery>,
) -> Result<Json<Value>, AuthError> {
    let now = crate::server::usage::now_unix().max(0) as u64;
    let Ok(permit) = HISTORY_IO.try_acquire() else {
        return Ok(Json(
            json!({"ok":false,"error":"Statistics history is busy"}),
        ));
    };
    let accounts = match super::current_config_and_users(&state).await {
        Ok((_, db)) => db
            .users
            .iter()
            .map(|u| (u.usage_account_key().into_owned(), u.username.clone()))
            .collect(),
        Err(_) => {
            return Ok(Json(
                json!({"ok":false,"error":"Current users unavailable"}),
            ))
        }
    };
    let stats = state.metrics.statistics.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        stats.users_overview(accounts, query, now)
    })
    .await;
    Ok(Json(match result {
        Ok(Ok(value)) => value,
        Ok(Err(error))
            if error.to_string() == crate::server::statistics::user_overview::snapshot::EXPIRED =>
        {
            json!({"ok":false,"snapshot_expired":true,"error":error.to_string()})
        }
        Ok(Err(error)) if error.to_string() == "Invalid statistics period" => {
            json!({"ok":false,"error":"Invalid statistics period"})
        }
        _ => json!({"ok":false,"error":"User statistics unavailable or invalid filters"}),
    }))
}

pub async fn statistics_users_export(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Query(query): Query<OverviewQuery>,
) -> Result<Json<Value>, AuthError> {
    let now = crate::server::usage::now_unix().max(0) as u64;
    let Ok(permit) = HISTORY_IO.try_acquire() else {
        return Ok(Json(
            json!({"ok":false,"error":"Statistics history is busy"}),
        ));
    };
    let accounts = match super::current_config_and_users(&state).await {
        Ok((_, db)) => db
            .users
            .iter()
            .map(|u| (u.usage_account_key().into_owned(), u.username.clone()))
            .collect(),
        Err(_) => {
            return Ok(Json(
                json!({"ok":false,"error":"Current users unavailable"}),
            ))
        }
    };
    let stats = state.metrics.statistics.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        stats.users_report_csv(accounts, query, now)
    })
    .await;
    Ok(Json(match result {
        Ok(Ok(value)) => value,
        Ok(Err(error))
            if error.to_string() == crate::server::statistics::user_overview::snapshot::EXPIRED =>
        {
            json!({"ok":false,"snapshot_expired":true,"error":error.to_string()})
        }
        Ok(Err(error)) if error.to_string() == "Invalid statistics period" => {
            json!({"ok":false,"error":"Invalid statistics period"})
        }
        Ok(Err(err))
            if err.to_string()
                == "Report is too large. Narrow the date range or select fewer users." =>
        {
            json!({"ok":false,"error":"Report is too large. Narrow the date range or select fewer users."})
        }
        _ => json!({"ok":false,"error":"User statistics export unavailable"}),
    }))
}

pub async fn statistics_profiles(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Query(query): Query<OverviewQuery>,
) -> Result<Json<Value>, AuthError> {
    profile_report(state, query, false).await
}

pub async fn statistics_profiles_export(
    State(state): State<Arc<ServerState>>,
    _guard: auth::AuthGuard,
    Query(query): Query<OverviewQuery>,
) -> Result<Json<Value>, AuthError> {
    profile_report(state, query, true).await
}

async fn profile_report(
    state: Arc<ServerState>,
    query: OverviewQuery,
    export: bool,
) -> Result<Json<Value>, AuthError> {
    let Ok(permit) = HISTORY_IO.try_acquire() else {
        return Ok(Json(
            json!({"ok":false,"error":"Statistics history is busy"}),
        ));
    };
    let Ok((_, db)) = super::current_config_and_users(&state).await else {
        return Ok(Json(
            json!({"ok":false,"error":"Current users unavailable"}),
        ));
    };
    let accounts = db
        .users
        .iter()
        .map(|u| (u.usage_account_key().into_owned(), u.username.clone()))
        .collect();
    let stats = state.metrics.statistics.clone();
    let now = crate::server::usage::now_unix().max(0) as u64;
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        stats.profiles_report(accounts, query, now, export)
    })
    .await;
    Ok(Json(match result {
        Ok(Ok(value)) => value,
        Ok(Err(err))
            if matches!(
                err.to_string().as_str(),
                "Invalid statistics period"
                    | "Report is too large. Narrow the date range or select fewer users."
            ) =>
        {
            json!({"ok":false,"error":err.to_string()})
        }
        _ => json!({"ok":false,"error":"Profile statistics unavailable or invalid filters"}),
    }))
}

fn history_range(q: &SessionHistoryQuery, server_time: u64) -> Option<(u64, u64)> {
    let until = q.until.unwrap_or(server_time);
    let since = match q.days {
        Some(days) if (1..=730).contains(&days) && q.since.is_none() => {
            until.saturating_sub(days * 86400)
        }
        Some(_) => return None,
        None => q.since.unwrap_or_else(|| {
            if q.traffic == Some(true) {
                until.saturating_sub(730 * 86400)
            } else {
                0
            }
        }),
    };
    (since <= until && (q.traffic != Some(true) || until - since <= 730 * 86400))
        .then_some((since, until))
}

#[test]
fn user_history_uses_server_clock_and_retains_paging_boundary() {
    let t = 1000 * 86400;
    let mut q = SessionHistoryQuery {
        days: Some(730),
        traffic: Some(true),
        ..Default::default()
    };
    assert_eq!(history_range(&q, t), Some((t - 730 * 86400, t)));
    q.until = Some(t);
    assert_eq!(history_range(&q, t + 1000), Some((t - 730 * 86400, t)));
    q.days = Some(731);
    assert_eq!(history_range(&q, t), None);
    q.days = Some(1);
    q.since = Some(t);
    assert_eq!(history_range(&q, t), None);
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
        let server_time = crate::server::usage::now_unix().max(0) as u64;
        let (since, until) = history_range(&q, server_time)
            .ok_or_else(|| anyhow::anyhow!("Invalid session history range"))?;
        let report_offset = if q.rollup == Some(true) {
            stats.report_offset_minutes(q.utc_offset_minutes)?
        } else {
            0
        };
        let mut value = stats.session_history(
            &account,
            since,
            until,
            q.limit.unwrap_or(50),
            q.offset.unwrap_or(0),
            SessionFilter {
                profile: q.profile.as_deref(),
                duration: q.duration.as_deref(),
                sort: q.sort.as_deref(),
            },
        )?;
        if q.traffic == Some(true) {
            value["traffic"] = if q.rollup == Some(true) {
                stats.user_traffic_rollup_source(
                    &account,
                    HistoryWindow::new(since, until)?,
                    q.calendar == Some(true),
                    report_offset,
                )?
            } else {
                stats.user_traffic_history(&account, since, until)?
            };
        }
        value["since"] = json!(since);
        value["until"] = json!(until);
        value["server_time"] = json!(server_time);
        value["utc_offset_minutes"] = json!(report_offset);
        Ok::<Value, anyhow::Error>(value)
    })
    .await;
    Ok(Json(match result {
        Ok(Ok(value)) => value,
        _ => json!({"ok":false,"error":"Session history unavailable or invalid range"}),
    }))
}
