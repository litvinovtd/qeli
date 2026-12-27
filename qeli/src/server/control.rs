use super::control_socket::ControlSocket;
use crate::config::users::UsersDb;
use crate::control_io::{self, IO_TIMEOUT, MAX_REQUEST, MAX_RESPONSE, RESPONSE_TIMEOUT};
use crate::server::handler::SessionShared;
use crate::server::{ProfileRuntime, ServerState, SessionMap};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;

/// Default control-socket path. Override with `QELI_CONTROL_SOCKET` — see
/// [`control_socket_path`].
pub const CONTROL_SOCKET: &str = "/var/run/qeli/control.sock";

/// The control socket this process binds / connects to.
///
/// Every CLI subcommand advertises a `--socket` flag, but the SERVER always bound the
/// constant, so pointing the flag anywhere else could only ever fail to connect: the flag
/// was, in effect, decoration. That also made two qeli instances on one host impossible
/// in separate network namespaces (they fight over a shared filesystem path) and blocked
/// any non-root run, where `/var/run` is not
/// writable. Honouring one environment variable on BOTH sides makes the flag mean
/// something without inventing a config key that has no natural section to live in — the
/// systemd unit or a shell can set it, and the CLI inherits the same default.
/// Workers still share a namespace-wide admission lease: a custom control path does not
/// permit concurrent workers to sweep each other's firewall in the same network namespace.
/// (Audit 2026-07-27, S3; namespace admission follow-up 2026-09-24.)
pub fn control_socket_path() -> String {
    std::env::var("QELI_CONTROL_SOCKET")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| CONTROL_SOCKET.to_string())
}

/// Return a mutable external entry, materializing an inline user as a file override when
/// a runtime control command needs to persist a change.
pub(crate) fn external_or_inline_user<'a>(
    db: &'a mut UsersDb,
    config: &crate::config::server::ServerConfig,
    username: &str,
) -> Option<&'a mut crate::config::users::UserEntry> {
    if db.users.iter().all(|user| user.username != username) {
        let inline = config
            .auth
            .users
            .iter()
            .find(|user| user.username == username)
            .cloned()?;
        db.users.push(inline);
    }
    db.users.iter_mut().find(|user| user.username == username)
}

fn apply_account_bandwidth(sessions: &SessionMap, users: &UsersDb, username: &str) {
    let Some(user) = users.find_user(username) else {
        return;
    };
    let key = user.usage_account_key();
    let limit = user.effective_bandwidth_limit(&users.groups);
    for session in sessions
        .by_ip
        .values()
        .filter(|session| session.usage_key == key)
    {
        session
            .bandwidth_limit_mbps
            .store(limit, std::sync::atomic::Ordering::Relaxed);
    }
}

fn usage_reset_failure(error: &anyhow::Error) -> String {
    if crate::util::atomic_write_was_published(error) {
        format!("usage reset was published, but its durability could not be confirmed: {error:#}")
    } else {
        format!("usage counter was not reset because it could not be persisted: {error:#}")
    }
}

/// Keep live auth aligned with a published INI even if its directory sync failed.
fn users_write_failure(
    config: &crate::config::server::ServerConfig,
    users: &mut UsersDb,
    error: &anyhow::Error,
) -> String {
    let mut message = crate::config::users::users_error_message(error);
    if crate::util::atomic_write_was_published(error) {
        match crate::server::load_users_db_for_runtime(config) {
            Ok(fresh) => {
                *users = fresh;
                message.push_str("; published users read back into live auth");
            }
            Err(readback) => message.push_str(&format!(
                "; readback failed: {}",
                crate::config::users::users_error_message(&readback)
            )),
        }
    } else {
        message.push_str("; users file change NOT applied");
    }
    message
}

#[derive(Clone, Copy)]
pub(crate) struct Pagination {
    page: u32,
    per_page: u32,
}

impl Pagination {
    pub(crate) fn optional(
        page: Option<u32>,
        per_page: Option<u32>,
    ) -> Result<Option<Self>, &'static str> {
        if page.is_none() && per_page.is_none() {
            return Ok(None);
        }
        let page = page.unwrap_or(1);
        let per_page = per_page.unwrap_or(50);
        if page == 0 || !(1..=200).contains(&per_page) {
            return Err("page must be at least 1 and per_page must be between 1 and 200");
        }
        Ok(Some(Self { page, per_page }))
    }

    pub(crate) fn apply<T>(self, rows: Vec<T>) -> (Vec<T>, serde_json::Value) {
        let total = rows.len();
        let per_page = self.per_page as usize;
        let offset = (self.page as usize - 1).saturating_mul(per_page).min(total);
        let page_rows = rows.into_iter().skip(offset).take(per_page).collect();
        (
            page_rows,
            serde_json::json!({"page": self.page, "per_page": self.per_page,
            "total": total, "pages": total.div_ceil(per_page)}),
        )
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct UserStateRequest {
    pub(crate) users_file: String,
    #[serde(flatten)]
    pub(crate) expected: ExpectedUserState,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum ExpectedUserState {
    Enabled {
        enabled: bool,
    },
    Revision {
        revision: String,
    },
    Deleted {
        deleted: bool,
    },
    Group {
        group_name: String,
        expected_group: Option<crate::config::users::GroupTemplate>,
    },
}

#[derive(Deserialize)]
struct Request {
    cmd: String,
    #[serde(default)]
    journal_changes: bool,
    #[serde(default)]
    username: String,
    #[serde(default)]
    profile: String,
    share: Option<super::share::ShareRequest>,
    user_state: Option<UserStateRequest>,
    reservations: Option<serde_json::Value>,
    profile_config: Option<crate::web::api::ProfileConfigRequest>,
    config_revision: Option<String>,
    client_profile: Option<String>,
    client_search: Option<String>,
    client_sort: Option<String>,
    page: Option<u32>,
    per_page: Option<u32>,
    #[serde(default)]
    mbps: u32,
    #[serde(default)]
    data_limit_gb: u64,
    #[serde(default)]
    expire_at: Option<i64>,
    /// Partial limit edit. Missing fields preserve their current value under
    /// the users-file lock; explicit null expiry means remove the expiry.
    #[serde(default)]
    limit_patch: Option<serde_json::Value>,
    #[serde(alias = "limit_users_file")]
    expected_users_file: Option<String>,
    expected_user_revision: Option<String>,
    #[cfg(feature = "experimental-peer-control")]
    #[serde(default)]
    peer_user: String,
    #[cfg(feature = "experimental-peer-control")]
    #[serde(default)]
    peer_pause_secs: Option<u32>,
    #[cfg(feature = "experimental-peer-control")]
    #[serde(default)]
    peer_offset: usize,
    #[cfg(feature = "experimental-peer-control")]
    #[serde(default)]
    peer_search: String,
    #[cfg(feature = "experimental-peer-control")]
    #[serde(default)]
    peer_path: String,
    #[serde(default)]
    diagnostic_session: u64,
    /// IP address argument (for unblock).
    #[serde(default)]
    ip: String,
}

pub(crate) fn validate_limit_patch(patch: &serde_json::Value) -> Result<(), String> {
    let Some(fields) = patch.as_object() else {
        return Err("limit patch must be an object".into());
    };
    if fields.is_empty()
        || fields
            .keys()
            .any(|key| !matches!(key.as_str(), "data_limit_gb" | "expire_at"))
    {
        return Err("specify data_limit_gb and/or expire_at only".into());
    }
    if let Some(value) = fields.get("data_limit_gb") {
        if value.as_u64().is_none() {
            return Err("data_limit_gb must be a non-negative whole number; 0 = unlimited".into());
        }
    }
    if let Some(value) = fields.get("expire_at") {
        if !value.is_null() && !value.as_i64().is_some_and(|value| value > 0) {
            return Err("expire_at must be a positive Unix timestamp; null = never expires".into());
        }
    }
    Ok(())
}

fn apply_limit_patch(user: &mut crate::config::users::UserEntry, patch: &serde_json::Value) {
    if let Some(value) = patch.get("data_limit_gb") {
        user.data_limit_gb = value.as_u64().expect("validated limit patch");
    }
    if let Some(value) = patch.get("expire_at") {
        user.expire_at = value.as_i64();
    }
}

#[derive(Serialize)]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    clients: Option<Vec<ClientInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

/// One blocked IP for the list-blocked response. Serialized as a JSON array into
/// `Response.message` (so no other `Response {..}` literal needs a new field).
#[derive(Serialize)]
pub struct BlockedInfo {
    pub ip: String,
    pub failures: u32,
    pub unblock_in_secs: u64,
}

#[derive(Deserialize, Serialize)]
pub struct ClientInfo {
    pub profile: String,
    pub username: String,
    /// Omitted by older workers. A legacy client cannot receive a reconnect policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kick_reconnect_supported: Option<bool>,
    /// Stable primary address retained for older clients of the control API.
    pub ip: String,
    /// Every address assigned to this session, in deterministic IPv4/IPv6 order.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Client's public source address (ip:port).
    pub peer: String,
    pub connected_secs: u64,
    pub session_id: String,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    /// Outbound packets dropped by writer-channel backpressure (rate-limit / slow
    /// client) — 0 in the healthy case.
    #[serde(default)]
    pub dropped: u64,
    pub bandwidth_limit_mbps: u32,
    /// Active bonded (multipath) streams — 1 for a single-link session.
    #[serde(default)]
    pub streams: u32,
    /// What the client SAYS it is — self-reported over the tunnel, never attested. `None`
    /// for a client that predates the report, or one whose report failed validation.
    /// `serde(default)` so a new CLI still parses an older server's reply, as with
    /// `dropped`/`streams`.
    #[serde(default)]
    pub client_version: Option<String>,
    #[serde(default)]
    pub client_platform: Option<String>,
}

/// Bind and secure the control socket before the data plane starts. A worker without this
/// socket is not manageable by the supervisor, so bind failures must be startup failures,
/// not errors hidden in a detached task.
pub(super) fn bind_control_server() -> anyhow::Result<ControlSocket> {
    let sock = control_socket_path();
    let listener = ControlSocket::bind(std::path::Path::new(&sock))?;
    log::info!("Control socket listening on {}", sock);
    Ok(listener)
}

pub(super) async fn run_control_server(
    state: Arc<ServerState>,
    listener: tokio::net::UnixListener,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let mut handlers = tokio::task::JoinSet::new();
    let result = loop {
        // Completed handlers count towards the cap until reaped. At capacity the
        // accept branch is disabled, but shutdown and task completion remain live.
        tokio::select! {
            biased;
            _ = crate::server_supervisor::wait_for_shutdown(&mut shutdown) => break Ok(()),
            joined = handlers.join_next(), if !handlers.is_empty() => {
                if let Some(Err(error)) = joined {
                    log::warn!("Control handler task panicked: {error}");
                }
            }
            accepted = listener.accept(), if handlers.len() < 16 => {
                let (stream, _) = match accepted {
                    Ok(value) => value,
                    Err(error) => break Err(anyhow::anyhow!("control accept failed: {error}")),
                };
                let state = state.clone();
                handlers.spawn(async move {
                    if let Err(error) = handle_control(stream, state).await {
                        log::debug!("Control handler error: {error}");
                    }
                });
            }
        }
    };
    // Close admission. The worker keeps the pathname lease until all handlers
    // and profiles finish. Do not cancel a disk/runtime update at
    // an arbitrary await. The worker supervisor retains its process grace limit.
    drop(listener);
    while let Some(joined) = handlers.join_next().await {
        if let Err(error) = joined {
            log::warn!("Control handler task panicked: {error}");
        }
    }
    result
}

// The transaction owns its guards until the disk write and in-memory update
// finish, even if a caller stops waiting for the response.
pub(crate) async fn run_user_transaction<F>(
    permits: &'static tokio::sync::Semaphore,
    transaction: F,
) -> Result<F::Output, String>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let permit = permits.acquire().await.map_err(|error| error.to_string())?;
    crate::web::api::retain_audited_response();
    let runtime = tokio::runtime::Handle::current();
    let transaction = crate::web::api::inherit_audit(transaction);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        runtime.block_on(transaction)
    })
    .await
    .map_err(|error| error.to_string())
}

#[cfg(test)]
#[tokio::test]
async fn dropping_a_user_transaction_response_does_not_cancel_its_storage_work() {
    use tokio::sync::oneshot;
    static PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let (begin, begun) = oneshot::channel();
    let (resume, resumed) = oneshot::channel();
    let (publish, published) = oneshot::channel();
    let waiter = tokio::spawn(run_user_transaction(&PERMITS, async move {
        begin.send(()).unwrap();
        resumed.await.unwrap();
        publish.send(()).unwrap();
    }));
    begun.await.unwrap();
    waiter.abort();
    assert!(waiter.await.unwrap_err().is_cancelled());
    assert_eq!(PERMITS.available_permits(), 0);
    resume.send(()).unwrap();
    published.await.unwrap();
    let _next = PERMITS.acquire().await.unwrap();
}

pub(crate) fn is_durable_mutation(command: &str) -> bool {
    matches!(
        command,
        "disable-user"
            | "enable-user"
            | "set-limit"
            | "patch-limit"
            | "patch-current-limit"
            | "set-bandwidth"
            | "reset-usage"
            | "reset-current-usage"
            | "share-link"
            | "reload-user-state"
            | "save-ip-reservations"
            | "publish-profile-config"
    )
}

async fn handle_control(
    mut stream: tokio::net::UnixStream,
    state: Arc<ServerState>,
) -> anyhow::Result<()> {
    let (reader, writer) = stream.split();
    let Some(line) = control_io::read_line(reader, MAX_REQUEST, IO_TIMEOUT).await? else {
        return Ok(());
    };
    let request = serde_json::from_str::<Request>(&line);
    let journal_requested = request
        .as_ref()
        .is_ok_and(|request| request.journal_changes);
    let (resp, details) = crate::web::api::capture_audit(async {
        match request {
            Ok(req) if is_durable_mutation(&req.cmd) => {
                static WRITES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
                // Dispatch contains the futures of all command branches. Keep
                // that large state off the transaction's stack as it moves
                // through the audit scope and the blocking executor.
                run_user_transaction(
                    &WRITES,
                    async move { Box::pin(dispatch(req, &state)).await },
                )
                .await
                .unwrap_or_else(|error| Response {
                    ok: false,
                    error: Some(error),
                    clients: None,
                    message: None,
                })
            }
            Ok(req) => Box::pin(dispatch(req, &state)).await,
            Err(e) => Response {
                ok: false,
                error: Some(format!("invalid JSON: {}", e)),
                clients: None,
                message: None,
            },
        }
    })
    .await;
    let mut wire = serde_json::to_value(&resp)?;
    if journal_requested {
        details.attach(&mut wire);
    }
    let out = serde_json::to_string(&wire)?;
    control_io::write_line(writer, &out, MAX_RESPONSE, IO_TIMEOUT).await?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionKick {
    Administrative,
    AllowReconnect,
    AccessRevoked,
}

type KickedSession = (Arc<SessionShared>, SessionKick);
type ProfileKicks = (String, Vec<KickedSession>);

async fn kick_user_on_profiles(
    profiles: &[Arc<ProfileRuntime>],
    username: &str,
    reason: SessionKick,
) -> usize {
    let mut batch = Vec::new();
    for profile in profiles {
        let _admission = profile.admission.lock().await;
        let (kicked, iroutes) = {
            let mut sessions = profile.sessions.write().await;
            let targets = sessions
                .by_ip
                .iter()
                .filter_map(|(ip, session)| (session.username == username).then_some((*ip, reason)))
                .collect();
            detach_kicks(&mut sessions, targets)
        };
        if !kicked.is_empty() {
            release_kicked_leases(profile, &kicked, &iroutes).await;
            batch.push((profile.name.clone(), kicked));
        }
    }
    finish_kicks(batch).await
}

fn detach_kicks(
    sessions: &mut SessionMap,
    targets: Vec<(IpAddr, SessionKick)>,
) -> (Vec<KickedSession>, Vec<String>) {
    let mut kicked = Vec::with_capacity(targets.len());
    let mut iroutes = Vec::new();
    for (ip, reason) in targets {
        if let Some(session) = sessions.remove(ip) {
            session.mark_revoked();
            iroutes.extend(sessions.take_client_routes(ip));
            kicked.push((session, reason));
        }
    }
    (kicked, iroutes)
}

/// The caller holds admission until the old routes and leases are released.
async fn release_kicked_leases(
    profile: &ProfileRuntime,
    kicked: &[KickedSession],
    iroutes: &[String],
) {
    let _ = crate::server::handler::program_client_subnet_routes(
        false,
        iroutes,
        &profile.config.tun.name,
    )
    .await;
    let mut pool = profile.pool.lock().await;
    for (session, _) in kicked {
        pool.release(&session.device_key);
    }
}

/// Deliver terminal messages with one deadline for the batch, after every profile
/// has released admission. A stalled client cannot delay another client's admission.
async fn finish_kicks(batch: Vec<ProfileKicks>) -> usize {
    #[cfg(feature = "experimental-roaming")]
    {
        let mut deliveries = tokio::task::JoinSet::new();
        for (_, kicked) in &batch {
            for (session, reason) in kicked {
                let session = session.clone();
                let reconnect_allowed = *reason == SessionKick::AllowReconnect;
                deliveries.spawn(async move {
                    session.send_administrative_kick(reconnect_allowed).await
                });
            }
        }
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while deliveries.join_next().await.is_some() {}
        })
        .await;
    }
    let mut count = 0;
    for (profile, kicked) in batch {
        count += kicked.len();
        for (session, reason) in kicked {
            session.kick_all();
            super::notify::fire_disconnect(&session.username, &profile, session.peer);
            if reason == SessionKick::AccessRevoked {
                super::notify::fire_enforced_disconnect(
                    &session.username,
                    &profile,
                    super::notify::AccountDisconnect::AccessRevoked,
                );
            }
        }
    }
    count
}

/// Apply current access policy, per-profile device caps and bandwidth to open sessions.
/// Compiled packet permissions require reconnect when changed. The existing kick
/// path owns admission, iroutes, ingress revocation and pool release.
pub(super) async fn apply_user_policy_to_sessions(state: &Arc<ServerState>) -> usize {
    let profiles: Vec<_> = state.profiles.read().await.values().cloned().collect();
    let mut batch = Vec::new();
    for profile in &profiles {
        let _admission = profile.admission.lock().await;
        let (kicked, iroutes) = {
            // Same lock order as admission. Keep the policy current until detachment.
            let users = state.users_db.read().await;
            let mut sessions = profile.sessions.write().await;
            let mut denied = Vec::new();
            let mut by_user: std::collections::HashMap<&str, Vec<_>> =
                std::collections::HashMap::new();
            for (&ip, session) in &sessions.by_ip {
                let Some(user) = users.find_user(&session.username).filter(|user| {
                    user.allowed_on_profile(&profile.name)
                        && user.permits_session_at(crate::server::usage::now_unix())
                }) else {
                    denied.push((ip, SessionKick::AccessRevoked));
                    continue;
                };
                session.bandwidth_limit_mbps.store(
                    user.effective_bandwidth_limit(&users.groups),
                    std::sync::atomic::Ordering::Relaxed,
                );
                if !crate::server::handler::session_access_policy_matches(
                    &profile.config,
                    &users,
                    session,
                ) {
                    denied.push((ip, SessionKick::Administrative));
                    continue;
                }
                by_user
                    .entry(&session.username)
                    .or_default()
                    .push((ip, session));
            }
            for (username, mut live) in by_user {
                let cap = users
                    .find_user(username)
                    .expect("authorized user above")
                    .effective_max_sessions(&users.groups);
                if cap > 0 && live.len() > cap as usize {
                    // Match admission: newest devices win. IDs break equal-time ties.
                    live.sort_unstable_by_key(|(_, session)| {
                        std::cmp::Reverse((session.connected_at, session.session_id))
                    });
                    denied.extend(
                        live.into_iter()
                            .skip(cap as usize)
                            .map(|(ip, _)| (ip, SessionKick::Administrative)),
                    );
                }
            }
            detach_kicks(&mut sessions, denied)
        };
        if !kicked.is_empty() {
            release_kicked_leases(profile, &kicked, &iroutes).await;
            batch.push((profile.name.clone(), kicked));
        }
    }
    #[cfg(feature = "experimental-peer-control")]
    for profile in &profiles {
        super::peer_control::reconcile(profile).await;
    }
    finish_kicks(batch).await
}

#[cfg(feature = "experimental-peer-control")]
async fn reconcile_peer_policies(state: &ServerState) {
    let profiles: Vec<_> = state.profiles.read().await.values().cloned().collect();
    for profile in profiles {
        super::peer_control::reconcile(&profile).await;
    }
}

/// Snapshot worker-lifetime roaming outcomes without exposing session locators, CIDs or proofs.
async fn roaming_status(state: &Arc<ServerState>) -> serde_json::Value {
    let profiles = state.profiles.read().await;
    let mut ordered = profiles.iter().collect::<Vec<_>>();
    ordered.sort_by_key(|(name, _)| *name);
    let mut out = Vec::with_capacity(ordered.len());

    for (name, profile) in ordered {
        let tcp = profile.tcp_roaming_metrics.snapshot();
        #[cfg(feature = "experimental-roaming")]
        let (
            tcp_sessions,
            orphaned_sessions,
            orphaned_bytes,
            udp_attempts,
            udp_commits,
            udp_failures,
            udp_sessions,
            udp_candidates,
            udp_cid_aliases,
        ) = {
            let tcp_sessions = profile
                .sessions
                .read()
                .await
                .by_ip
                .values()
                .filter(|session| session.tcp_roaming.is_some())
                .count();
            let (orphaned_sessions, orphaned_bytes) = {
                let limiter = crate::server::lock_or_recover(
                    &profile.tcp_orphans,
                    "control::roaming_tcp_orphans",
                );
                (limiter.sessions(), limiter.bytes())
            };
            let udp = profile.udp_roaming_registry.stats();
            (
                tcp_sessions,
                orphaned_sessions,
                orphaned_bytes,
                udp.attempts_total,
                udp.commits_total,
                udp.failures_total,
                udp.active_sessions,
                udp.active_candidates,
                udp.cid_aliases,
            )
        };
        #[cfg(not(feature = "experimental-roaming"))]
        let (
            tcp_sessions,
            orphaned_sessions,
            orphaned_bytes,
            udp_attempts,
            udp_commits,
            udp_failures,
            udp_sessions,
            udp_candidates,
            udp_cid_aliases,
        ) = (
            0usize, 0usize, 0usize, 0u64, 0u64, 0u64, 0usize, 0usize, 0usize,
        );

        out.push(serde_json::json!({
            "name": name,
            "enabled": profile.config.roaming.enabled,
            "feature_compiled": cfg!(feature = "experimental-roaming"),
            "transport": profile.config.bind.transport,
            "worker_lifetime": true,
            "tcp": {
                "attempts_total": tcp.attempts_total,
                "commits_total": tcp.commits_total,
                "failures_total": tcp.failures_total,
                "grace_expired_total": tcp.grace_expired_total,
                "active_sessions": tcp_sessions,
                "orphaned_sessions": orphaned_sessions,
                "orphaned_bytes": orphaned_bytes,
            },
            "udp": {
                "attempts_total": udp_attempts,
                "commits_total": udp_commits,
                "failures_total": udp_failures,
                "active_sessions": udp_sessions,
                "active_candidates": udp_candidates,
                "cid_aliases": udp_cid_aliases,
            },
        }));
    }

    serde_json::json!({ "profiles": out })
}
#[derive(Clone, Copy, Default, Deserialize, Serialize)]
pub(crate) struct SessionTotals {
    pub(crate) sessions: usize,
    pub(crate) bytes_sent: u64,
    pub(crate) bytes_recv: u64,
    pub(crate) dropped: u64,
    pub(crate) streams: u64,
}

impl SessionTotals {
    pub(crate) fn merge(&mut self, other: Self) {
        self.sessions += other.sessions;
        self.bytes_sent = self.bytes_sent.saturating_add(other.bytes_sent);
        self.bytes_recv = self.bytes_recv.saturating_add(other.bytes_recv);
        self.dropped = self.dropped.saturating_add(other.dropped);
        self.streams = self.streams.saturating_add(other.streams);
    }
}

pub(crate) type ProfileSessionTotals = std::collections::BTreeMap<String, SessionTotals>;

fn decode_session_totals(reply: &serde_json::Value) -> Option<ProfileSessionTotals> {
    if reply.get("ok")?.as_bool()? {
        serde_json::from_str(reply.get("message")?.as_str()?).ok()
    } else {
        None
    }
}

const LEGACY_CLIENT_PAGE_SIZE: u32 = 200;

#[derive(Clone, Copy, Deserialize)]
struct LegacyClientPagination {
    page: u32,
    per_page: u32,
    total: usize,
    pages: u32,
}

async fn legacy_client_page(
    socket: &str,
    profile: Option<&str>,
    page: u32,
) -> Result<(Vec<serde_json::Value>, Option<LegacyClientPagination>), String> {
    use serde_json::{json, Value};

    let request = json!({
        "cmd": "list-clients",
        "client_profile": profile,
        "page": page,
        "per_page": LEGACY_CLIENT_PAGE_SIZE,
    });
    let text = send_command(socket, &request.to_string())
        .await
        .map_err(|_| {
            "Legacy VPN worker did not return session data; upgrade the worker for paged queries"
                .to_owned()
        })?;
    let mut reply: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
    if reply["ok"].as_bool() != Some(true) {
        return Err(reply["error"]
            .as_str()
            .unwrap_or("VPN worker rejected the query")
            .to_owned());
    }
    let pagination = if let Some(message) = reply["message"].as_str() {
        let metadata: LegacyClientPagination =
            serde_json::from_str(message).map_err(|error| error.to_string())?;
        if metadata.page != page
            || metadata.per_page != LEGACY_CLIENT_PAGE_SIZE
            || metadata.pages as usize != metadata.total.div_ceil(LEGACY_CLIENT_PAGE_SIZE as usize)
        {
            return Err("VPN worker returned invalid session pagination".to_owned());
        }
        Some(metadata)
    } else {
        None
    };
    let clients = reply
        .get_mut("clients")
        .and_then(Value::as_array_mut)
        .map(std::mem::take)
        .ok_or("VPN worker omitted active clients")?;
    Ok((clients, pagination))
}

async fn legacy_client_snapshot(
    socket: &str,
    profile: Option<&str>,
) -> Result<Option<Vec<serde_json::Value>>, String> {
    let (mut rows, pagination) = legacy_client_page(socket, profile, 1).await?;
    let Some(first) = pagination else {
        // Pre-pagination workers reply with one complete list.
        return Ok(Some(rows));
    };

    for page in 2..=first.pages {
        let (batch, metadata) = legacy_client_page(socket, profile, page).await?;
        let metadata = metadata.ok_or("VPN worker changed during session listing")?;
        if metadata.total != first.total {
            return Ok(None);
        }
        rows.extend(batch);
    }

    // Different pages are separate live reads. Deduplicate by profile and
    // session ID so an insertion at a page boundary cannot inflate counters.
    let mut identities = std::collections::HashSet::with_capacity(rows.len());
    for row in &rows {
        let id = (row["profile"].as_str(), row["session_id"].as_str());
        if !matches!(id, (Some(_), Some(_))) {
            return Err("VPN worker omitted a session identity".to_owned());
        }
        identities.insert(id);
    }
    Ok((identities.len() == rows.len() && rows.len() == first.total).then_some(rows))
}

pub(crate) async fn legacy_client_rows(
    socket: &str,
    profile: Option<&str>,
) -> Result<Vec<serde_json::Value>, String> {
    for _ in 0..2 {
        if let Some(mut rows) = legacy_client_snapshot(socket, profile).await? {
            if let Some(profile) = profile {
                rows.retain(|client| client["profile"].as_str() == Some(profile));
            }
            return Ok(rows);
        }
    }
    Err("VPN sessions changed during listing; retry the request".to_owned())
}

async fn query_session_totals(socket: &str) -> Option<ProfileSessionTotals> {
    use serde_json::{json, Value};

    let reply: Value = serde_json::from_str(
        &send_command(socket, &json!({"cmd": "session-totals"}).to_string())
            .await
            .ok()?,
    )
    .ok()?;
    if reply["error"].as_str() != Some("unknown command: session-totals") {
        return decode_session_totals(&reply);
    }

    // During an upgrade, the previous worker may still be serving this socket.
    let mut totals = ProfileSessionTotals::new();
    for client in legacy_client_rows(socket, None).await.ok()? {
        let profile = client["profile"].as_str()?.to_string();
        totals.entry(profile).or_default().merge(SessionTotals {
            sessions: 1,
            bytes_sent: client["bytes_sent"].as_u64().unwrap_or(0),
            bytes_recv: client["bytes_recv"].as_u64().unwrap_or(0),
            dropped: client["dropped"].as_u64().unwrap_or(0),
            streams: client["streams"].as_u64().unwrap_or(1),
        });
    }
    Some(totals)
}

pub(crate) struct SessionSnapshot {
    pub worker_ok: bool,
    pub totals: Option<ProfileSessionTotals>,
}

pub(crate) async fn query_session_snapshot(socket: &str) -> SessionSnapshot {
    let totals = query_session_totals(socket).await;
    // The rolling-upgrade fallback can reject a moving page boundary even
    // while the worker is healthy. Only probe separately when totals failed.
    let worker_ok = totals.is_some() || query_worker_readiness(socket, None).await.is_some();
    SessionSnapshot { worker_ok, totals }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkerReadiness {
    Ready,
    Starting,
    NoEnabledProfiles,
}

pub(crate) struct WorkerReadinessSnapshot {
    pub state: WorkerReadiness,
    pub config_revision: Option<String>,
}

pub(crate) async fn query_worker_readiness(
    socket: &str,
    worker_pid: Option<i32>,
) -> Option<WorkerReadinessSnapshot> {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let reply = send_command_to(socket, r#"{"cmd":"ready-revision"}"#, worker_pid)
            .await
            .ok()?;
        let mut reply: serde_json::Value = serde_json::from_str(&reply).ok()?;
        if reply["error"].as_str() == Some("unknown command: ready-revision") {
            let legacy = send_command_to(socket, r#"{"cmd":"ready"}"#, worker_pid)
                .await
                .ok()?;
            reply = serde_json::from_str(&legacy).ok()?;
        }
        parse_worker_readiness(&reply)
    })
    .await
    .ok()?
}

/// Probe the Unix peer of the specified supervisor, including after a package rollback.
pub async fn ready_worker_pid(supervisor_pid: i32, socket: Option<&str>) -> anyhow::Result<i32> {
    anyhow::ensure!(supervisor_pid > 0, "Invalid supervisor PID");
    let socket = socket
        .map(str::to_owned)
        .or_else(|| {
            let env = std::fs::read(format!("/proc/{supervisor_pid}/environ")).ok()?;
            env.split(|byte| *byte == 0)
                .find_map(|entry| entry.strip_prefix(b"QELI_CONTROL_SOCKET="))
                .and_then(|path| std::str::from_utf8(path).ok())
                .map(str::trim)
                .filter(|path| !path.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(control_socket_path);
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::net::UnixStream::connect(&socket),
    )
    .await??;
    let pid = stream
        .peer_cred()?
        .pid()
        .ok_or_else(|| anyhow::anyhow!("Control socket peer has no PID"))?;
    drop(stream);
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
    anyhow::ensure!(
        worker_parent_pid(&status) == Some(supervisor_pid),
        "Control socket does not belong to a child of supervisor {supervisor_pid}"
    );
    let ready = query_worker_readiness(&socket, Some(pid))
        .await
        .is_some_and(|snapshot| {
            matches!(
                snapshot.state,
                WorkerReadiness::Ready | WorkerReadiness::NoEnabledProfiles
            )
        });
    anyhow::ensure!(ready, "VPN worker has not confirmed profile readiness");
    Ok(pid)
}

fn worker_parent_pid(status: &str) -> Option<i32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:"))?
        .trim()
        .parse()
        .ok()
}

#[test]
fn readiness_uses_the_process_parent_field() {
    assert_eq!(
        worker_parent_pid("Name:\tqeli\nPid:\t92\nPPid:\t91\n"),
        Some(91)
    );
    assert_eq!(worker_parent_pid("Name:\tqeli\nTracerPid:\t92\n"), None);
}

#[tokio::test]
async fn readiness_probe_checks_the_supervisor_and_uses_legacy_ready_on_rollback() {
    let dir = std::env::temp_dir().join(format!(
        "qeli-ready-probe-{}-{}",
        std::process::id(),
        rand::random::<u64>(),
    ));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("control.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let peer = tokio::spawn(async move {
        // The probe checks the Unix peer credentials before sending a request.
        drop(listener.accept().await.unwrap());
        drop(listener.accept().await.unwrap());
        for (command, reply) in [
            (
                "ready-revision",
                serde_json::json!({"ok":false,"error":"unknown command: ready-revision"}),
            ),
            ("ready", serde_json::json!({"ok":true,"message":"ready"})),
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = control_io::read_line(&mut stream, MAX_REQUEST, IO_TIMEOUT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&request).unwrap()["cmd"],
                command
            );
            control_io::write_line(&mut stream, &reply.to_string(), MAX_RESPONSE, IO_TIMEOUT)
                .await
                .unwrap();
        }
    });
    let parent = worker_parent_pid(&std::fs::read_to_string("/proc/self/status").unwrap()).unwrap();
    assert!(ready_worker_pid(i32::MAX, path.to_str()).await.is_err());
    assert_eq!(
        ready_worker_pid(parent, path.to_str()).await.unwrap(),
        std::process::id() as i32
    );
    peer.await.unwrap();
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

fn parse_worker_readiness(reply: &serde_json::Value) -> Option<WorkerReadinessSnapshot> {
    if reply["ok"].as_bool() != Some(true) {
        return None;
    }
    let message = reply["message"].as_str()?;
    let details = serde_json::from_str::<serde_json::Value>(message).ok();
    let state = match details
        .as_ref()
        .and_then(|details| details["state"].as_str())
        .unwrap_or(message)
    {
        "ready" => WorkerReadiness::Ready,
        "profiles_not_ready" => WorkerReadiness::Starting,
        "no_enabled_profiles" => WorkerReadiness::NoEnabledProfiles,
        _ => return None,
    };
    Some(WorkerReadinessSnapshot {
        state,
        config_revision: details
            .and_then(|details| details["config_revision"].as_str().map(str::to_owned)),
    })
}

#[test]
fn readiness_accepts_current_and_legacy_worker_replies() {
    let details =
        serde_json::json!({"state": "no_enabled_profiles", "config_revision": "revision"});
    let current = parse_worker_readiness(&serde_json::json!({
        "ok": true, "message": details.to_string(),
    }))
    .unwrap();
    assert_eq!(current.state, WorkerReadiness::NoEnabledProfiles);
    assert_eq!(current.config_revision.as_deref(), Some("revision"));

    let legacy =
        parse_worker_readiness(&serde_json::json!({"ok": true, "message": "ready"})).unwrap();
    assert_eq!(legacy.state, WorkerReadiness::Ready);
    assert!(legacy.config_revision.is_none());
}

async fn session_totals(state: &ServerState) -> ProfileSessionTotals {
    use std::sync::atomic::Ordering;
    let profiles = state.profiles.read().await;
    let mut totals = ProfileSessionTotals::new();
    for (name, profile) in profiles.iter() {
        let sessions = profile.sessions.read().await;
        let mut total = SessionTotals::default();
        for session in sessions.by_ip.values() {
            total.merge(SessionTotals {
                sessions: 1,
                bytes_sent: session.bytes_sent.load(Ordering::Relaxed),
                bytes_recv: session.bytes_recv.load(Ordering::Relaxed),
                dropped: session.dropped.load(Ordering::Relaxed),
                streams: session.stream_count() as u64,
            });
        }
        totals.insert(name.clone(), total);
    }
    totals
}

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct AccountSessions {
    pub(crate) count: usize,
    pub(crate) addresses: std::collections::BTreeSet<std::net::IpAddr>,
}

pub(crate) const ACCOUNT_SESSIONS_PAGED: &str = "account session snapshot requires paged clients";

#[derive(Default)]
struct AccountSnapshot {
    accounts: std::collections::BTreeMap<String, AccountSessions>,
    estimated_bytes: usize,
}

impl AccountSnapshot {
    fn add(&mut self, username: &str, addresses: impl Iterator<Item = std::net::IpAddr>) -> bool {
        let account = self.accounts.entry(username.to_owned()).or_insert_with(|| {
            // The account JSON is itself encoded as a string in the control
            // envelope. Four times the name length bounds double escaping.
            self.estimated_bytes += username.len() * 4 + 64;
            AccountSessions::default()
        });
        account.count += 1;
        for address in addresses {
            if account.addresses.insert(address) {
                self.estimated_bytes += 64;
            }
        }
        self.estimated_bytes <= MAX_RESPONSE / 2
    }
}

async fn account_sessions(
    state: &ServerState,
) -> Result<std::collections::BTreeMap<String, AccountSessions>, &'static str> {
    let profiles = state.profiles.read().await;
    let mut snapshot = AccountSnapshot::default();
    for profile in profiles.values() {
        for session in profile.sessions.read().await.by_ip.values() {
            if !snapshot.add(&session.username, session.assigned_addresses()) {
                return Err(ACCOUNT_SESSIONS_PAGED);
            }
        }
    }
    Ok(snapshot.accounts)
}

#[cfg(test)]
#[test]
fn account_snapshot_requests_paged_fallback_before_ipc_limit() {
    let mut snapshot = AccountSnapshot::default();
    let ip = "2001:db8::1".parse().unwrap();
    assert!(snapshot.add("alice", std::iter::once(ip)));
    assert!(snapshot.add("alice", std::iter::once(ip)));
    assert_eq!(snapshot.accounts["alice"].count, 2);
    let mut accepted = 0;
    for id in 0..100_000 {
        if !snapshot.add(&format!("user-{id:059}"), std::iter::once(ip)) {
            break;
        }
        accepted += 1;
    }
    assert!(accepted > 0 && accepted < 100_000);
    let inner = serde_json::to_string(&snapshot.accounts).unwrap();
    let wire = serde_json::json!({"ok":true,"message":inner}).to_string();
    assert!(wire.len() < MAX_RESPONSE);
}

pub(crate) fn validate_client_controls(
    search: Option<&str>,
    sort: Option<&str>,
) -> Result<(), &'static str> {
    if search.is_some_and(|search| search.len() > 1024) {
        return Err("client search must be at most 1024 bytes");
    }
    if sort.is_some_and(|sort| {
        !matches!(
            sort,
            "uptime_desc" | "username_asc" | "profile_asc" | "traffic_desc" | "drops_desc"
        )
    }) {
        return Err("unknown client sort");
    }
    Ok(())
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct ClientSortKey {
    rank: std::cmp::Reverse<u128>,
    group: String,
    username: String,
    profile: String,
    ip: String,
    session_id: String,
}

struct ClientOrder<'a> {
    search: Option<String>,
    sort: Option<&'a str>,
}

impl<'a> ClientOrder<'a> {
    fn new(search: Option<&str>, sort: Option<&'a str>) -> Self {
        Self {
            search: search
                .map(|value| value.trim().to_lowercase())
                .filter(|value| !value.is_empty()),
            sort,
        }
    }

    fn matches<'b>(&self, keys: impl IntoIterator<Item = &'b str>) -> bool {
        self.search.as_ref().is_none_or(|search| {
            keys.into_iter()
                .any(|value| value.to_lowercase().contains(search))
        })
    }

    fn key(
        &self,
        profile: &str,
        username: &str,
        ip: &str,
        session_id: String,
        rank: u128,
    ) -> ClientSortKey {
        let group = match self.sort {
            Some("profile_asc") | None => profile.to_lowercase(),
            _ => String::new(),
        };
        ClientSortKey {
            rank: std::cmp::Reverse(rank),
            group,
            username: username.to_lowercase(),
            profile: profile.to_owned(),
            ip: ip.to_owned(),
            session_id,
        }
    }

    fn sort_rank(
        &self,
        uptime: impl FnOnce() -> u64,
        traffic: impl FnOnce() -> u128,
        drops: impl FnOnce() -> u64,
    ) -> u128 {
        match self.sort {
            Some("uptime_desc") => uptime() as u128,
            Some("traffic_desc") => traffic(),
            Some("drops_desc") => drops() as u128,
            _ => 0,
        }
    }
}

pub(crate) fn refine_client_rows(
    rows: &mut Vec<ClientInfo>,
    search: Option<&str>,
    sort: Option<&str>,
) {
    let order = ClientOrder::new(search, sort);
    rows.retain(|row| {
        order.matches(
            [
                Some(row.username.as_str()),
                Some(row.ip.as_str()),
                Some(row.peer.as_str()),
                Some(row.profile.as_str()),
                row.client_version.as_deref(),
                row.client_platform.as_deref(),
            ]
            .into_iter()
            .flatten(),
        )
    });
    rows.sort_by_cached_key(|row| {
        let rank = order.sort_rank(
            || row.connected_secs,
            || row.bytes_sent as u128 + row.bytes_recv as u128,
            || row.dropped,
        );
        order.key(
            &row.profile,
            &row.username,
            &row.ip,
            row.session_id.clone(),
            rank,
        )
    });
}

#[cfg(test)]
#[test]
fn client_search_and_sort_apply_before_pagination() {
    fn row(username: &str, profile: &str, platform: &str, sent: u64, recv: u64) -> ClientInfo {
        serde_json::from_value(serde_json::json!({
            "profile": profile, "username": username, "ip": "192.0.2.1",
            "peer": "198.51.100.1:443", "connected_secs": 2, "session_id": username,
            "bytes_sent": sent, "bytes_recv": recv, "bandwidth_limit_mbps": 0,
            "client_platform": platform,
        }))
        .unwrap()
    }
    assert!(validate_client_controls(Some(&"a".repeat(1025)), None).is_err());
    assert!(validate_client_controls(None, Some("invalid")).is_err());
    let mut clients = vec![
        row("beta", "second", "Linux", 20, 0),
        row("first", "first", "android", u64::MAX, 1),
        row("alpha", "first", "linux", u64::MAX, u64::MAX),
    ];
    refine_client_rows(&mut clients, Some("  LINUX "), Some("traffic_desc"));
    let (page, metadata) = Pagination::optional(Some(2), Some(1))
        .unwrap()
        .unwrap()
        .apply(clients);
    assert_eq!(page[0].username, "beta");
    assert_eq!(metadata["total"], 2);
    assert_eq!(metadata["pages"], 2);
}

fn client_info(profile: String, ip: String, session: &super::SessionShared) -> ClientInfo {
    use std::sync::atomic::Ordering;
    let (version, platform) = session.reported_client().unzip();
    ClientInfo {
        profile,
        username: session.username.clone(),
        kick_reconnect_supported: Some(session.management_v1),
        ip,
        addresses: session
            .assigned_addresses()
            .map(|address| address.to_string())
            .collect(),
        peer: session.peer.to_string(),
        session_id: session.session_id.to_string(),
        connected_secs: session.connected_at.elapsed().as_secs(),
        bytes_sent: session.bytes_sent.load(Ordering::Relaxed),
        bytes_recv: session.bytes_recv.load(Ordering::Relaxed),
        dropped: session.dropped.load(Ordering::Relaxed),
        bandwidth_limit_mbps: session.bandwidth_limit_mbps.load(Ordering::Relaxed),
        streams: session.stream_count() as u32,
        client_version: version,
        client_platform: platform,
    }
}

async fn client_list(state: &ServerState, request: &Request) -> Response {
    let paging = match Pagination::optional(request.page, request.per_page) {
        Ok(paging) => paging,
        Err(message) => {
            return Response {
                ok: false,
                error: Some(message.into()),
                clients: None,
                message: None,
            };
        }
    };
    let advanced = request.cmd == "query-clients";
    if let Err(message) = validate_client_controls(
        request.client_search.as_deref(),
        request.client_sort.as_deref(),
    ) {
        return Response {
            ok: false,
            error: Some(message.into()),
            clients: None,
            message: None,
        };
    }
    let profiles = state.profiles.read().await;
    let mut sessions = Vec::new();
    for (name, profile) in profiles.iter() {
        if request
            .client_profile
            .as_ref()
            .is_some_and(|filter| filter != name)
        {
            continue;
        }
        let current = profile.sessions.read().await;
        sessions.extend(
            current
                .by_ip
                .values()
                .map(|session| (name.clone(), session.client_ip.to_string(), session.clone())),
        );
    }
    drop(profiles);
    if advanced {
        use std::sync::atomic::Ordering;
        let order = ClientOrder::new(
            request.client_search.as_deref(),
            request.client_sort.as_deref(),
        );
        sessions.retain(|(profile, ip, session)| {
            if order.matches([session.username.as_str(), ip.as_str(), profile.as_str()])
                || order.matches([session.peer.to_string().as_str()])
            {
                return true;
            }
            session
                .reported_client()
                .is_some_and(|(version, platform)| {
                    order.matches([version.as_str(), platform.as_str()])
                })
        });
        sessions.sort_by_cached_key(|(profile, ip, session)| {
            let rank = order.sort_rank(
                || session.connected_at.elapsed().as_secs(),
                || {
                    session.bytes_sent.load(Ordering::Relaxed) as u128
                        + session.bytes_recv.load(Ordering::Relaxed) as u128
                },
                || session.dropped.load(Ordering::Relaxed),
            );
            order.key(
                profile,
                &session.username,
                ip,
                session.session_id.to_string(),
                rank,
            )
        });
    } else if paging.is_some() {
        sessions.sort_unstable_by(|(lp, li, ls), (rp, ri, rs)| {
            (lp, &ls.username, li, ls.session_id).cmp(&(rp, &rs.username, ri, rs.session_id))
        });
    }
    let (sessions, pagination) = if let Some(paging) = paging {
        let (page, pagination) = paging.apply(sessions);
        (page, Some(pagination.to_string()))
    } else {
        (sessions, None)
    };
    let clients = sessions
        .into_iter()
        .map(|(profile, ip, session)| client_info(profile, ip, &session))
        .collect();
    Response {
        ok: true,
        error: None,
        clients: Some(clients),
        message: pagination,
    }
}

async fn reload_user_state(req: Request, state: &Arc<ServerState>) -> Response {
    let result = async {
        let expected = req
            .user_state
            .ok_or_else(|| anyhow::anyhow!("user state required"))?;
        anyhow::ensure!(
            state.config.auth.users_file == expected.users_file,
            "auth.users_file has changed. Restart the VPN worker to apply the new users file."
        );
        anyhow::ensure!(
            super::reload_on_sighup(state).await,
            "VPN worker rejected the users reload. Check the server logs."
        );
        let users = state.users_db.read().await;
        let live = users
            .users
            .iter()
            .find(|user| user.username == req.username);
        let applied = match expected.expected {
            ExpectedUserState::Enabled { enabled } => {
                live.is_some_and(|user| user.enabled == enabled)
            }
            ExpectedUserState::Revision { revision } => {
                live.is_some_and(|user| crate::web::api::user_revision(user) == revision)
            }
            ExpectedUserState::Deleted { deleted } => deleted && live.is_none(),
            ExpectedUserState::Group {
                group_name,
                expected_group,
            } => users.groups.get(&group_name) == expected_group.as_ref(),
        };
        anyhow::ensure!(
            applied,
            "VPN worker did not load the requested user or group state"
        );
        Ok::<_, anyhow::Error>(())
    }
    .await;
    Response {
        ok: result.is_ok(),
        error: result.err().map(|error| error.to_string()),
        clients: None,
        message: None,
    }
}

async fn disable_user(req: Request, state: &Arc<ServerState>) -> Response {
    if req.username.is_empty() {
        return Response {
            ok: false,
            error: Some("username required".into()),
            clients: None,
            message: None,
        };
    }

    // Re-read under the lock and apply the change there: this worker's copy may
    // be older than the file (the supervisor/CLI also write it).
    let (disabled, save_err) = {
        let auth_config = state.live_auth_config.read().await;
        let mut config = state.config.clone();
        config.auth = auth_config.clone();
        let users_file = config.auth.users_file.clone();
        let mut users = state.users_db.write().await;
        match crate::web::api::audited_users_update(&users_file, &config, |db| {
            let found = match external_or_inline_user(db, &config, &req.username) {
                Some(u) => {
                    u.enabled = false;
                    true
                }
                None => false,
            };
            let effective = crate::server::effective_users_from_external(&config, db.clone())?;
            Ok((found, effective))
        }) {
            Ok((_fresh, (found, effective))) => {
                *users = effective;
                (found, None)
            }
            Err(e) => {
                log::error!("Failed to save users file after disable: {}", e);
                (true, Some(users_write_failure(&config, &mut users, &e)))
            }
        }
    };

    if !disabled {
        return Response {
            ok: false,
            error: Some(format!("user '{}' not found in users file", req.username)),
            clients: None,
            message: None,
        };
    }

    // Revoke every affected session before delivering terminal messages.
    let target_profiles: Vec<Arc<ProfileRuntime>> =
        state.profiles.read().await.values().cloned().collect();
    let total_kicked =
        kick_user_on_profiles(&target_profiles, &req.username, SessionKick::AccessRevoked).await;

    match save_err {
        Some(e) => Response {
            ok: false,
            error: Some(format!(
                "disable update for '{}' could not be confirmed; {} current session(s) were kicked ({})",
                req.username, total_kicked, e
            )),
            clients: None,
            message: None,
        },
        None => Response {
            ok: true,
            error: None,
            clients: None,
            message: Some(format!(
                "user '{}' disabled — {} session(s) kicked",
                req.username, total_kicked
            )),
        },
    }
}

async fn update_user_limit(req: Request, state: &Arc<ServerState>) -> Response {
    let patch = if req.cmd != "set-limit" {
        let patch = req.limit_patch.clone().unwrap_or(serde_json::Value::Null);
        if let Err(error) = validate_limit_patch(&patch) {
            return Response {
                ok: false,
                error: Some(error),
                clients: None,
                message: None,
            };
        }
        Some(patch)
    } else {
        None
    };
    if req.username.is_empty() {
        return Response {
            ok: false,
            error: Some("username required".into()),
            clients: None,
            message: None,
        };
    }
    let (revision, save_err) = {
        let auth_config = state.live_auth_config.read().await;
        if req.cmd == "patch-current-limit"
            && req.expected_users_file.as_deref() != Some(auth_config.users_file.as_str())
        {
            return Response {
                ok: false,
                error: Some(
                    "auth.users_file has changed. Restart the VPN worker to apply the new users file."
                        .into(),
                ),
                clients: None,
                message: None,
            };
        }
        let mut config = state.config.clone();
        config.auth = auth_config.clone();
        let users_file = config.auth.users_file.clone();
        let mut users = state.users_db.write().await;
        match crate::web::api::audited_users_update(&users_file, &config, |db| {
            let user = external_or_inline_user(db, &config, &req.username);
            crate::web::api::check_user_revision(
                req.expected_user_revision.as_deref(),
                user.as_deref(),
            )?;
            let revision = user.map(|user| {
                if let Some(patch) = &patch {
                    apply_limit_patch(user, patch);
                } else {
                    user.data_limit_gb = req.data_limit_gb;
                    user.expire_at = req.expire_at;
                }
                crate::web::api::user_revision(user)
            });
            let effective = crate::server::effective_users_from_external(&config, db.clone())?;
            Ok((revision, effective))
        }) {
            Ok((_fresh, (revision, effective))) => {
                *users = effective;
                (revision, None)
            }
            Err(error) if error.is::<crate::web::api::UserRevisionConflict>() => {
                return Response {
                    ok: false,
                    error: Some(error.to_string()),
                    clients: None,
                    message: None,
                };
            }
            Err(e) => {
                log::error!("Failed to save users file after set-limit: {}", e);
                (None, Some(users_write_failure(&config, &mut users, &e)))
            }
        }
    };
    #[cfg(feature = "experimental-peer-control")]
    reconcile_peer_policies(state).await;
    match (revision, save_err) {
        (_, Some(e)) => Response {
            ok: false,
            error: Some(format!("limit update could not be confirmed ({})", e)),
            clients: None,
            message: None,
        },
        (Some(revision), None) => Response {
            ok: true,
            error: None,
            clients: None,
            message: Some(if req.cmd == "patch-current-limit" {
                revision
            } else {
                format!("limits for '{}' updated", req.username)
            }),
        },
        (None, None) => Response {
            ok: false,
            error: Some(format!("user '{}' not found in users file", req.username)),
            clients: None,
            message: None,
        },
    }
}

async fn reset_user_usage(req: Request, state: &Arc<ServerState>) -> Response {
    if req.username.is_empty() {
        return Response {
            ok: false,
            error: Some("username required".into()),
            clients: None,
            message: None,
        };
    }
    let auth = state.live_auth_config.read().await;
    if req.cmd == "reset-current-usage"
        && req.expected_users_file.as_deref() != Some(auth.users_file.as_str())
    {
        return Response {
            ok: false,
            error: Some(
                "auth.users_file has changed. Restart the VPN worker to apply the new users file."
                    .into(),
            ),
            clients: None,
            message: None,
        };
    }
    if req.cmd == "reset-current-usage" && req.expected_user_revision.is_none() {
        return Response {
            ok: false,
            error: Some("user revision required".into()),
            clients: None,
            message: None,
        };
    }
    let users = state.users_db.read().await;
    let account = users
        .users
        .iter()
        .find(|user| user.username == req.username);
    if let Err(conflict) =
        crate::web::api::check_user_revision(req.expected_user_revision.as_deref(), account)
    {
        return Response {
            ok: false,
            error: Some(conflict.to_string()),
            clients: None,
            message: None,
        };
    }
    let key = account.map_or_else(
        || req.username.clone(),
        |user| user.usage_account_key().into_owned(),
    );
    let result = state.usage.reset_and_flush_async(key).await;
    drop(users);
    drop(auth);
    match result {
        Ok(()) => Response {
            ok: true,
            error: None,
            clients: None,
            message: Some(format!("usage counter reset for '{}'", req.username)),
        },
        Err(error) => Response {
            ok: false,
            error: Some(usage_reset_failure(&error)),
            clients: None,
            message: None,
        },
    }
}

async fn enable_user(req: Request, state: &Arc<ServerState>) -> Response {
    if req.username.is_empty() {
        return Response {
            ok: false,
            error: Some("username required".into()),
            clients: None,
            message: None,
        };
    }
    let auth_config = state.live_auth_config.read().await;
    let mut config = state.config.clone();
    config.auth = auth_config.clone();
    let users_file = config.auth.users_file.clone();
    let mut users = state.users_db.write().await;
    let outcome = crate::web::api::audited_users_update(&users_file, &config, |db| {
        let found = match external_or_inline_user(db, &config, &req.username) {
            Some(u) => {
                u.enabled = true;
                true
            }
            None => false,
        };
        let effective = crate::server::effective_users_from_external(&config, db.clone())?;
        Ok((found, effective))
    });
    let found = match &outcome {
        Ok((_fresh, (found, effective))) => {
            *users = effective.clone();
            *found
        }
        Err(_) => true, // report the save failure, not "no such user"
    };
    if found {
        match outcome {
            Ok(_) => Response {
                ok: true,
                error: None,
                clients: None,
                message: Some(format!("user '{}' enabled", req.username)),
            },
            Err(e) => {
                log::error!("Failed to save users file after enable: {}", e);
                Response {
                    ok: false,
                    error: Some(format!(
                        "enable update for '{}' could not be confirmed ({})",
                        req.username,
                        users_write_failure(&config, &mut users, &e)
                    )),
                    clients: None,
                    message: None,
                }
            }
        }
    } else {
        Response {
            ok: false,
            error: Some(format!("user '{}' not found", req.username)),
            clients: None,
            message: None,
        }
    }
}

fn bandwidth_targets<T: Clone>(
    profiles: &std::collections::HashMap<String, T>,
    requested: &str,
) -> Result<Vec<T>, String> {
    if !requested.is_empty() && !profiles.contains_key(requested) {
        return Err(format!("profile '{}' not found", requested));
    }
    // The override is persisted on the account, not on a profile. Apply it
    // to all of the account's live sessions regardless of the originating row.
    Ok(profiles.values().cloned().collect())
}

#[cfg(test)]
#[test]
fn bandwidth_target_is_account_wide_even_from_one_profile() {
    let profiles = std::collections::HashMap::from([("a".to_owned(), 1), ("b".to_owned(), 2)]);
    let mut targets = bandwidth_targets(&profiles, "a").unwrap();
    targets.sort();
    assert_eq!(targets, vec![1, 2]);
    assert!(bandwidth_targets(&profiles, "missing").is_err());
}

async fn set_user_bandwidth(req: Request, state: &Arc<ServerState>) -> Response {
    if req.username.is_empty() {
        return Response {
            ok: false,
            error: Some("username required".into()),
            clients: None,
            message: None,
        };
    }
    let profiles = state.profiles.read().await;
    let target_profiles = match bandwidth_targets(&profiles, &req.profile) {
        Ok(profiles) => profiles,
        Err(error) => {
            return Response {
                ok: false,
                error: Some(error),
                clients: None,
                message: None,
            }
        }
    };
    drop(profiles);

    let (found, save_err, published) = {
        let auth_config = state.live_auth_config.read().await;
        if req
            .expected_users_file
            .as_deref()
            .is_some_and(|expected| expected != auth_config.users_file)
        {
            return Response {
                ok: false,
                error: Some("auth.users_file has changed. Restart the VPN worker to apply the new users file.".into()),
                clients: None,
                message: None,
            };
        }
        let mut config = state.config.clone();
        config.auth = auth_config.clone();
        let users_file = config.auth.users_file.clone();
        let mut users = state.users_db.write().await;
        match crate::web::api::audited_users_update(&users_file, &config, |db| {
            let user = external_or_inline_user(db, &config, &req.username);
            crate::web::api::check_user_revision(
                req.expected_user_revision.as_deref(),
                user.as_deref(),
            )?;
            let found = match user {
                Some(user) => {
                    user.bandwidth.limit_mbps = req.mbps;
                    user.bandwidth.burst_mbps = req.mbps.saturating_add(req.mbps / 4);
                    true
                }
                None => false,
            };
            let effective = crate::server::effective_users_from_external(&config, db.clone())?;
            Ok((found, effective))
        }) {
            Ok((_fresh, (found, effective))) => {
                *users = effective;
                (found, None, found)
            }
            Err(error) if error.is::<crate::web::api::UserRevisionConflict>() => {
                return Response {
                    ok: false,
                    error: Some(error.to_string()),
                    clients: None,
                    message: None,
                };
            }
            Err(e) => {
                log::error!("Failed to save users file after set-bandwidth: {}", e);
                let published = crate::util::atomic_write_was_published(&e);
                (
                    true,
                    Some(users_write_failure(&config, &mut users, &e)),
                    published,
                )
            }
        }
    };
    if published {
        for profile in target_profiles {
            let _admission = profile.admission.lock().await;
            let users = state.users_db.read().await;
            let sessions = profile.sessions.read().await;
            apply_account_bandwidth(&sessions, &users, &req.username);
        }
        #[cfg(feature = "experimental-peer-control")]
        reconcile_peer_policies(state).await;
    }

    if !found {
        return Response {
            ok: false,
            error: Some(format!("user '{}' not found", req.username)),
            clients: None,
            message: None,
        };
    }

    match save_err {
        Some(e) => Response {
            ok: false,
            error: Some(format!(
                "bandwidth update for {} to {} Mbps could not be confirmed ({})",
                req.username, req.mbps, e
            )),
            clients: None,
            message: None,
        },
        None => Response {
            ok: true,
            error: None,
            clients: None,
            message: Some(if req.mbps == 0 {
                format!("personal bandwidth override cleared for {}", req.username)
            } else {
                format!("bandwidth for {} set to {} Mbps", req.username, req.mbps)
            }),
        },
    }
}

async fn dispatch(req: Request, state: &Arc<ServerState>) -> Response {
    // Audit-log every administrative (state-changing) control command. list-clients
    // is read-only and may be polled, so it is excluded to avoid log spam.
    if req.cmd != "ready"
        && req.cmd != "ready-revision"
        && req.cmd != "list-clients"
        && req.cmd != "session-totals"
        && req.cmd != "query-clients"
        && req.cmd != "account-sessions"
        && req.cmd != "list-blocked"
        && req.cmd != "roaming-stats"
        && req.cmd != "queue-stats"
        && req.cmd != "peer-stats"
        && req.cmd != "peer-user-policy"
        && req.cmd != "tun-stats"
        && req.cmd != "tcp-diagnostics"
        && req.cmd != "notify-delivery-stats"
        && req.cmd != "preflight-tun-owners"
    {
        log::info!(
            "CONTROL action='{}' user='{}' profile='{}' mbps={} ip='{}'",
            crate::util::log_sanitize(&req.cmd),
            crate::util::log_identity(&req.username),
            crate::util::log_sanitize(&req.profile),
            req.mbps,
            crate::util::log_sanitize(&req.ip)
        );
    }
    match req.cmd.as_str() {
        "ready" | "ready-revision" => {
            let live = state.profiles.read().await;
            let mut configured = state
                .config
                .profiles
                .iter()
                .filter(|profile| profile.enabled)
                .peekable();
            let readiness = if configured.peek().is_none() {
                "no_enabled_profiles"
            } else if configured.all(|profile| {
                live.get(&profile.name)
                    .is_some_and(|runtime| runtime.ready.load(std::sync::atomic::Ordering::Acquire))
            }) {
                "ready"
            } else {
                "profiles_not_ready"
            };
            Response {
                ok: true,
                error: None,
                clients: None,
                message: Some(if req.cmd == "ready-revision" {
                    serde_json::json!({
                        "state": readiness,
                        "config_revision": state.startup_config_revision,
                    })
                    .to_string()
                } else {
                    readiness.to_owned()
                }),
            }
        }
        "preflight-tun-owners" => {
            let profiles = state.profiles.read().await;
            let tuns: Vec<_> = profiles
                .values()
                .filter_map(|profile| profile.preflight_tun.as_ref())
                .collect();
            Response {
                ok: true,
                error: None,
                clients: None,
                message: Some(serde_json::json!(tuns).to_string()),
            }
        }
        "list-clients" | "query-clients" => client_list(state, &req).await,
        "account-sessions" => match account_sessions(state).await {
            Ok(accounts) => Response {
                ok: true,
                error: None,
                clients: None,
                message: serde_json::to_string(&accounts).ok(),
            },
            Err(error) => Response {
                ok: false,
                error: Some(error.into()),
                clients: None,
                message: None,
            },
        },
        "session-totals" => Response {
            ok: true,
            error: None,
            clients: None,
            message: Some(serde_json::json!(session_totals(state).await).to_string()),
        },

        "notify-delivery-stats" => Response {
            ok: true,
            error: None,
            clients: None,
            message: Some(super::notify::delivery_history().to_string()),
        },
        "tcp-diagnostics" => {
            #[cfg(target_os = "linux")]
            let diagnostics = {
                let profiles = state.profiles.read().await;
                let profile = profiles.get(&req.profile).cloned();
                drop(profiles);
                if let Some(profile) = profile {
                    let sessions = profile.sessions.read().await;
                    sessions
                        .by_ip
                        .values()
                        .find(|session| session.session_id == req.diagnostic_session)
                        .map(|session| session.tcp_diagnostics())
                } else {
                    None
                }
            };
            #[cfg(not(target_os = "linux"))]
            let diagnostics: Option<serde_json::Value> = None;
            Response {
                ok: diagnostics.is_some(),
                error: diagnostics
                    .is_none()
                    .then(|| "TCP session diagnostics unavailable".to_string()),
                clients: None,
                message: diagnostics.map(|value| value.to_string()),
            }
        }
        "tun-stats" => {
            let profiles = state.profiles.read().await;
            let counters: std::collections::BTreeMap<_, _> = profiles
                .iter()
                .map(|(name, p)| (name.clone(), p.tun_metrics.snapshot()))
                .collect();
            Response {
                ok: true,
                error: None,
                clients: None,
                message: Some(
                    serde_json::json!({"scope":"server_tun_pipeline","profiles":counters})
                        .to_string(),
                ),
            }
        }
        "profile-settings" => Response {
            ok: true,
            error: None,
            clients: None,
            message: Some(
                super::profile_status::snapshot(state, req.config_revision.as_deref())
                    .await
                    .to_string(),
            ),
        },
        "queue-stats" => {
            let profiles = state.profiles.read().await;
            let profile_readiness: std::collections::BTreeMap<_, _> = profiles
                .iter()
                .map(|(name, profile)| {
                    (
                        name.clone(),
                        profile.ready.load(std::sync::atomic::Ordering::Acquire),
                    )
                })
                .collect();
            let buffers: std::collections::BTreeMap<_, _> = profiles
                .iter()
                .map(|(name, profile)| {
                    (
                        name.clone(),
                        profile.udp_buffer_counters.socket_diagnostics(),
                    )
                })
                .collect();
            let fragmentation: std::collections::BTreeMap<_, _> = profiles.iter().map(|(name, profile)| {
                let snapshot = profile.udp_buffer_counters.path.snapshot();
                (name.clone(), serde_json::json!({"fragmented_records":snapshot.fragmented_records,"fragments_created":snapshot.fragments_created}))
            }).collect();
            let tun_pipeline: std::collections::BTreeMap<_, _> = profiles
                .iter()
                .map(|(name, profile)| (name.clone(), profile.tun_metrics.snapshot()))
                .collect();
            let session_drops_60s: std::collections::BTreeMap<_, _> = profiles
                .iter()
                .map(|(name, profile)| (name.clone(), profile.recent_session_drops.last_minute()))
                .collect();
            let recordizer_reassembly: std::collections::BTreeMap<_, _> = profiles
                .iter()
                .map(|(name, profile)| {
                    (
                        name.clone(),
                        profile.udp_buffer_counters.recordizer.snapshot(),
                    )
                })
                .collect();
            let losses: std::collections::BTreeMap<_, _> = profiles
                .iter()
                .map(|(name, profile)| {
                    let counters = profile.udp_buffer_counters.snapshot();
                    (
                        name.clone(),
                        serde_json::json!({
                            "kernel": counters.kernel_drops,
                            "pool": counters.pool_exhausted_drops,
                            "queue": counters.queue_full_drops,
                            "oversize": counters.oversize_drops,
                            "unsupported": counters.unsupported_drops,
                            "tun_write": counters.tun_write_drops,
                        }),
                    )
                })
                .collect();
            #[cfg(feature = "experimental-peer-control")]
            let direct_pairs = profiles
                .iter()
                .filter_map(|(name, profile)| {
                    super::peer_control::direct_pair_count(profile).map(|count| (name, count))
                })
                .collect::<std::collections::BTreeMap<_, _>>();
            #[cfg(not(feature = "experimental-peer-control"))]
            let direct_pairs = serde_json::Value::Null;
            let queues: std::collections::BTreeMap<_, _> = profiles
                .iter()
                .map(|(name, profile)| {
                    (
                        name.clone(),
                        profile.udp_buffer_counters.receive_queue.snapshot(),
                    )
                })
                .collect();
            Response {
                ok: true,
                error: None,
                clients: None,
                message: Some(
                    serde_json::json!({"profiles": queues, "scope": "udp_batch_handoff", "data_fragmentation": fragmentation, "udp_socket_buffers": buffers,
                        "losses": losses, "recordizer_reassembly": recordizer_reassembly, "tun_pipeline": tun_pipeline, "direct_pairs": direct_pairs,
                        "profile_readiness": profile_readiness, "session_drops_60s": session_drops_60s,
                        "worker_pid": std::process::id()})
                        .to_string(),
                ),
            }
        }

        "peer-user-policy" => {
            let users = state.users_db.read().await;
            Response {
                ok: true,
                error: None,
                clients: None,
                message: Some(
                    serde_json::json!({
                        "effective_disabled": users.find_user(&req.username)
                            .map(|user| user.peer_direct_disabled),
                        "last_reload_failed": state.last_users_reload_failed.load(
                            std::sync::atomic::Ordering::Acquire),
                    })
                    .to_string(),
                ),
            }
        }
        #[cfg(feature = "experimental-peer-control")]
        "peer-stats" | "peer-pause" => {
            // Hold the registry lease through mutation so a successful pause
            // cannot target a generation that was already replaced.
            let profiles = state.profiles.read().await;
            let result = if let Some(profile) = profiles.get(&req.profile) {
                if req.cmd == "peer-stats" {
                    Ok(Some(
                        super::peer_control::panel_snapshot(
                            profile,
                            req.peer_offset,
                            &req.peer_search,
                            &req.peer_path,
                        )
                        .await
                        .to_string(),
                    ))
                } else if let Some(seconds) = req.peer_pause_secs.filter(|_| {
                    [&req.username, &req.peer_user]
                        .iter()
                        .all(|name| !name.is_empty() && name.len() <= 64)
                }) {
                    super::peer_control::pause_pair(profile, &req.username, &req.peer_user, seconds)
                        .await.map(|()| {
                            log::info!("CONTROL direct pair policy profile='{}' user='{}' peer='{}' pause_secs={seconds}",
                                crate::util::log_sanitize(&req.profile),
                                crate::util::log_identity(&req.username), crate::util::log_identity(&req.peer_user));
                            None
                        })
                } else {
                    Err("Pair accounts and pause duration are required")
                }
            } else {
                Err("Profile worker is unavailable")
            };
            match result {
                Ok(message) => Response {
                    ok: true,
                    error: None,
                    clients: None,
                    message,
                },
                Err(error) => Response {
                    ok: false,
                    error: Some(error.into()),
                    clients: None,
                    message: None,
                },
            }
        }
        "roaming-stats" => Response {
            ok: true,
            error: None,
            clients: None,
            message: Some(roaming_status(state).await.to_string()),
        },
        "kick" | "kick-reconnect" => {
            if req.username.is_empty() {
                return Response {
                    ok: false,
                    error: Some("username required".into()),
                    clients: None,
                    message: None,
                };
            }
            let target_profiles: Vec<Arc<ProfileRuntime>> = {
                let profiles = state.profiles.read().await;
                if req.profile.is_empty() {
                    profiles.values().cloned().collect()
                } else {
                    match profiles.get(&req.profile) {
                        Some(p) => vec![p.clone()],
                        None => {
                            return Response {
                                ok: false,
                                error: Some(format!("profile '{}' not found", req.profile)),
                                clients: None,
                                message: None,
                            };
                        }
                    }
                }
            };
            let reason = if req.cmd == "kick-reconnect" {
                SessionKick::AllowReconnect
            } else {
                SessionKick::Administrative
            };
            let total_kicked = kick_user_on_profiles(&target_profiles, &req.username, reason).await;

            if total_kicked == 0 {
                Response {
                    ok: false,
                    error: Some(format!("user '{}' not connected", req.username)),
                    clients: None,
                    message: None,
                }
            } else {
                Response {
                    ok: true,
                    error: None,
                    clients: None,
                    message: Some(format!(
                        "kicked {} ({} session(s))",
                        req.username, total_kicked
                    )),
                }
            }
        }

        "share-link" => {
            let result = match req.share {
                Some(share) => super::share::issue(state, &req.username, &req.profile, share).await,
                None => Err(anyhow::anyhow!("share parameters required")),
            };
            match result {
                Ok(reply) => Response {
                    ok: true,
                    error: None,
                    clients: None,
                    message: Some(serde_json::json!(reply).to_string()),
                },
                Err(error) => Response {
                    ok: false,
                    error: Some(error.to_string()),
                    clients: None,
                    message: None,
                },
            }
        }

        "publish-profile-config" => {
            let result = match req.profile_config {
                Some(request) => crate::web::api::publish_profile_config(state, request).await,
                None => {
                    serde_json::json!({"ok": false, "error": "Configuration proposal required"})
                }
            };
            Response {
                ok: true,
                error: None,
                clients: None,
                message: Some(result.to_string()),
            }
        }

        "profile-restart-required" => {
            let result = match req.config_revision.as_deref() {
                Some(revision) => crate::web::api::profile_restart_required(state, revision).await,
                None => Err(anyhow::anyhow!("Configuration revision required")),
            };
            match result {
                Ok(required) => Response {
                    ok: true,
                    error: None,
                    clients: None,
                    message: Some(required.to_string()),
                },
                Err(error) => Response {
                    ok: false,
                    error: Some(error.to_string()),
                    clients: None,
                    message: None,
                },
            }
        }

        "save-ip-reservations" => {
            let result = match req.reservations {
                Some(body) => {
                    crate::web::api::save_user_ip_reservations(state.clone(), req.username, body)
                        .await
                }
                None => serde_json::json!({"ok": false, "error": "IP reservation edits required"}),
            };
            Response {
                ok: true, // This envelope acknowledges the worker reply, including a rejected save.
                error: None,
                clients: None,
                message: Some(result.to_string()),
            }
        }

        "reload-user-state" => reload_user_state(req, state).await,
        "disable-user" => disable_user(req, state).await,
        "set-limit" | "patch-limit" | "patch-current-limit" => update_user_limit(req, state).await,
        "reset-usage" | "reset-current-usage" => reset_user_usage(req, state).await,
        "enable-user" => enable_user(req, state).await,
        "set-bandwidth" => set_user_bandwidth(req, state).await,
        "show-routes" => {
            if req.username.is_empty() {
                return Response {
                    ok: false,
                    error: Some("username required".into()),
                    clients: None,
                    message: None,
                };
            }
            let users = state.users_db.read().await;
            match users.find_user(&req.username) {
                Some(user) if !user.routes.is_empty() => {
                    let routes: Vec<String> = user
                        .routes
                        .iter()
                        .map(|r| {
                            format!(
                                "{} via {} metric {}",
                                r.cidr,
                                // An omitted gateway resolves to the tun.address of whichever
                                // profile the user connects on (build_routes_json_for_user), and
                                // a user may span profiles — so name that rule rather than print
                                // one profile's address as if it were the answer.
                                r.gateway.as_deref().unwrap_or("<profile tun.address>"),
                                r.metric.unwrap_or(100)
                            )
                        })
                        .collect();
                    Response {
                        ok: true,
                        error: None,
                        clients: None,
                        message: Some(routes.join("; ")),
                    }
                }
                Some(_) => Response {
                    ok: true,
                    error: None,
                    clients: None,
                    message: Some("using global advertised_routes".into()),
                },
                None => Response {
                    ok: false,
                    error: Some(format!("user '{}' not found", req.username)),
                    clients: None,
                    message: None,
                },
            }
        }

        "list-blocked" => {
            let mut list: Vec<BlockedInfo> = {
                let tracker = state.failed_auth.lock().await;
                tracker
                    .list_blocked_ips()
                    .into_iter()
                    .map(|(ip, failures, secs)| BlockedInfo {
                        ip: ip.to_string(),
                        failures,
                        unblock_in_secs: secs,
                    })
                    .collect()
            };
            list.sort_by(|a, b| a.ip.cmp(&b.ip));
            let json = serde_json::to_string(&list).unwrap_or_else(|_| "[]".into());
            Response {
                ok: true,
                error: None,
                clients: None,
                message: Some(json),
            }
        }
        "unblock" => match req.ip.parse::<std::net::IpAddr>() {
            Ok(ip) => {
                let removed = state.failed_auth.lock().await.unblock_ip(ip);
                if removed {
                    Response {
                        ok: true,
                        error: None,
                        clients: None,
                        message: Some(format!("IP {} unblocked", ip)),
                    }
                } else {
                    Response {
                        ok: false,
                        error: Some(format!("IP {} was not blocked", ip)),
                        clients: None,
                        message: None,
                    }
                }
            }
            Err(_) => Response {
                ok: false,
                error: Some(format!(
                    "'{}' is not a valid IP address",
                    crate::util::log_sanitize(&req.ip)
                )),
                clients: None,
                message: None,
            },
        },
        "unblock-all" => {
            let n = state.failed_auth.lock().await.clear_all_ips();
            Response {
                ok: true,
                error: None,
                clients: None,
                message: Some(format!("cleared {} blocked/penalized IP(s)", n)),
            }
        }

        cmd => Response {
            ok: false,
            error: Some(format!("unknown command: {}", cmd)),
            clients: None,
            message: None,
        },
    }
}

pub async fn send_command(socket_path: &str, cmd_json: &str) -> anyhow::Result<String> {
    send_command_to(socket_path, cmd_json, None).await
}

pub(crate) async fn supervised_command(
    state: &ServerState,
    mut command: serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    use std::sync::atomic::Ordering;
    let pid = state.metrics.worker_pid.load(Ordering::Relaxed);
    anyhow::ensure!(
        pid > 0,
        "VPN worker is unavailable. Try again when it is running."
    );
    crate::web::api::request_audit(&mut command);
    let command = command.to_string();
    anyhow::ensure!(
        command.len() <= MAX_REQUEST,
        "request to VPN worker exceeds the maximum size"
    );
    let response = send_command_to(&control_socket_path(), &command, Some(pid)).await?;
    anyhow::ensure!(
        state.metrics.worker_pid.load(Ordering::Relaxed) == pid,
        "VPN worker restarted during the request"
    );
    let mut response: serde_json::Value = serde_json::from_str(&response)?;
    crate::web::api::receive_audit(&mut response);
    anyhow::ensure!(
        response["ok"] == true,
        "{}",
        response["error"]
            .as_str()
            .unwrap_or("VPN worker rejected the request")
    );
    Ok(response)
}

pub(crate) async fn query_live_tuns(worker_pid: i32) -> Option<Vec<super::preflight::LiveTun>> {
    let reply = send_command_to(
        &control_socket_path(),
        r#"{"cmd":"preflight-tun-owners"}"#,
        Some(worker_pid),
    )
    .await
    .ok()?;
    let response: serde_json::Value = serde_json::from_str(&reply).ok()?;
    if response.get("ok")?.as_bool() != Some(true) {
        return None;
    }
    serde_json::from_str(response.get("message")?.as_str()?).ok()
}

pub(crate) async fn send_command_to(
    socket_path: &str,
    cmd_json: &str,
    worker_pid: Option<i32>,
) -> anyhow::Result<String> {
    let mut stream = tokio::time::timeout(IO_TIMEOUT, tokio::net::UnixStream::connect(socket_path))
        .await
        .map_err(|_| anyhow::anyhow!("Timed out connecting to control socket {socket_path}"))?
        .map_err(|error| {
            anyhow::anyhow!(
                "Cannot connect to control socket {socket_path}: {error}\nIs the server running?"
            )
        })?;
    if let Some(worker_pid) = worker_pid {
        anyhow::ensure!(
            stream.peer_cred()?.pid() == Some(worker_pid),
            "control socket does not belong to the supervised worker"
        );
    }
    control_io::write_line(&mut stream, cmd_json, MAX_REQUEST, IO_TIMEOUT).await?;
    let response = control_io::read_line(&mut stream, MAX_RESPONSE, RESPONSE_TIMEOUT)
        .await
        .map_err(|error| anyhow::anyhow!("Cannot read control reply from {socket_path}: {error}"))?
        .ok_or_else(|| anyhow::anyhow!("Control socket {socket_path} closed without a reply"))?;
    Ok(response.trim().to_string())
}

#[cfg(test)]
mod tests {
    //! Coverage for the control channel's input layer (audit 7.1). The dispatcher
    //! itself needs a full ServerState to exercise, but the security-relevant edge —
    //! parsing an untrusted command off the socket without panicking on malformed /
    //! unknown / wrong-typed input — is unit-testable and is what these lock in.
    use super::*;

    #[test]
    fn clearing_the_personal_rate_applies_group_policy_to_the_current_account_only() {
        use crate::config::users::{GroupTemplate, UserEntry};
        use std::sync::atomic::Ordering::Relaxed;
        let current = crate::server::client_route_tests::session(1, "10.8.0.2".parse().unwrap());
        let mut retired =
            crate::server::client_route_tests::session(2, "10.8.0.3".parse().unwrap());
        Arc::get_mut(&mut retired)
            .unwrap()
            .username
            .clone_from(&current.username);
        current.bandwidth_limit_mbps.store(4, Relaxed);
        retired.bandwidth_limit_mbps.store(7, Relaxed);
        let mut sessions = crate::server::client_route_tests::empty_map();
        sessions.insert(current.clone());
        sessions.insert(retired.clone());
        let users = UsersDb {
            users: vec![UserEntry {
                username: current.username.clone(),
                enabled: true,
                group: Some("staff".into()),
                ..Default::default()
            }],
            groups: [(
                "staff".into(),
                GroupTemplate {
                    bandwidth_limit_mbps: Some(19),
                    ..Default::default()
                },
            )]
            .into(),
        };
        apply_account_bandwidth(&sessions, &users, &current.username);
        assert_eq!(current.bandwidth_limit_mbps.load(Relaxed), 19);
        assert_eq!(retired.bandwidth_limit_mbps.load(Relaxed), 7);
    }

    #[test]
    fn detaching_a_session_revokes_it_and_unpublishes_routes_before_delivery() {
        let address: IpAddr = "10.8.0.2".parse().unwrap();
        let session = crate::server::client_route_tests::session(1, address);
        let mut sessions = crate::server::client_route_tests::empty_map();
        sessions.insert(session.clone());
        sessions.client_routes.push(
            crate::server::ClientRoute::parse("192.0.2.0/24", address, session.clone()).unwrap(),
        );

        let (retired, iroutes) =
            detach_kicks(&mut sessions, vec![(address, SessionKick::Administrative)]);
        assert_eq!(retired.len(), 1);
        assert!(session.is_revoked());
        assert_eq!(iroutes, ["192.0.2.0/24"]);
        assert!(sessions.get_by_address(address).is_none());
        assert!(sessions
            .route_lookup("192.0.2.1".parse().unwrap())
            .is_none());

        let replacement = crate::server::client_route_tests::session(2, address);
        assert!(sessions.insert(replacement.clone()).is_none());
        retired[0].0.kick_all();
        assert!(!replacement.is_revoked());
        assert_eq!(sessions.get_by_address(address).unwrap().session_id, 2);
    }

    #[cfg(feature = "experimental-roaming")]
    #[tokio::test(start_paused = true)]
    async fn terminal_kicks_share_one_deadline_across_profiles() {
        use crate::protocol::packet::PacketCodec;
        use crate::server::handler::StreamHandle;
        use std::{sync::Mutex, time::Duration};
        use tokio::sync::{mpsc, watch};

        let mut receivers = Vec::new();
        let mut batch = Vec::new();
        for id in 1..=3 {
            let mut session =
                crate::server::client_route_tests::session(id, "10.8.0.2".parse().unwrap());
            Arc::get_mut(&mut session).unwrap().management_v1 = true;
            let (writer, _) = mpsc::channel(1);
            let (terminal_management, terminal_rx) = mpsc::channel(1);
            let (kick_tx, kick_rx) = mpsc::channel(1);
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            session.streams.lock().unwrap().push(StreamHandle {
                logical_slot_id: 0,
                ready: true,
                stream_id: 0,
                tcp_sample: None,
                codec: Arc::new(Mutex::new(PacketCodec::new([0; 32]))),
                writer,
                terminal_management,
                kick_tx,
                retire_tx: watch::channel(false).0,
                shutdown_tx,
            });
            session.mark_revoked();
            let reason = match id {
                1 => SessionKick::Administrative,
                2 => SessionKick::AllowReconnect,
                _ => SessionKick::AccessRevoked,
            };
            receivers.push((terminal_rx, kick_rx, shutdown_rx, id == 2));
            batch.push((format!("profile-{id}"), vec![(session, reason)]));
        }

        let start = tokio::time::Instant::now();
        // All writers accept the request but leave its delivery receipt pending.
        assert_eq!(finish_kicks(batch).await, 3);
        assert!((Duration::from_secs(2)..Duration::from_secs(3)).contains(&start.elapsed()));
        for (mut terminal, mut kick, shutdown, expected) in receivers {
            use crate::protocol::control_v2::{
                decode, decode_management, ManagementEvent, Reassembler, ReassemblyOutcome,
            };
            let mut receiver = Reassembler::new();
            let mut delivered = None;
            for frame in terminal.try_recv().unwrap().frames {
                let result = receiver
                    .push_management(std::time::Instant::now(), decode(&frame).unwrap())
                    .unwrap();
                if let ReassemblyOutcome::Complete(message) = result {
                    delivered = decode_management(&message).unwrap();
                }
            }
            let Some(ManagementEvent::Kick(event)) = delivered else {
                panic!("missing KICK")
            };
            assert_eq!(event.reconnect_allowed, expected);
            assert!(kick.try_recv().is_ok());
            assert!(*shutdown.borrow());
        }
    }

    #[tokio::test]
    async fn worker_confirms_user_state_only_after_reloading_its_users_file() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-reload-state-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let users_file = dir.join("users.conf");
        let config_path = dir.join("server.conf");
        let raw = format!(
            "[auth]\nusers_file={}\n[profile:p]\nbind.port=443\n",
            users_file.display()
        );
        let config = crate::config::parse_server_config(&raw).unwrap();
        std::fs::write(&config_path, &raw).unwrap();
        let state = super::super::test_api_state(config, &config_path);
        std::fs::write(
            &users_file,
            "[user:alice]\npassword_hash=original\nenabled=false\n",
        )
        .unwrap();
        let request = |path: &std::path::Path, mut expected: serde_json::Value| {
            expected["users_file"] = serde_json::json!(path);
            serde_json::from_value(serde_json::json!({
                "cmd":"reload-user-state", "username":"alice",
                "user_state":expected,
            }))
            .unwrap()
        };
        let disabled = serde_json::json!({"enabled":false});
        let reply = dispatch(request(&dir.join("pending.conf"), disabled.clone()), &state).await;
        assert!(!reply.ok);
        assert!(reply.error.unwrap().contains("auth.users_file"));
        assert!(state.users_db.read().await.users.is_empty());
        let reply = dispatch(request(&users_file, disabled), &state).await;
        assert!(reply.ok, "{:?}", reply.error);
        {
            let db = state.users_db.read().await;
            assert_eq!(db.users[0].username, "alice");
            assert!(!db.users[0].enabled);
        }
        let deleted = serde_json::json!({"deleted":true});
        assert!(
            !dispatch(request(&users_file, deleted.clone()), &state)
                .await
                .ok
        );
        std::fs::write(&users_file, "").unwrap();
        let reply = dispatch(request(&users_file, deleted), &state).await;
        assert!(reply.ok, "{:?}", reply.error);
        assert!(state.users_db.read().await.users.is_empty());

        let group = serde_json::json!({
            "group_name": "staff",
            "expected_group": {"bandwidth_limit_mbps": 25, "max_sessions": 2, "allowed_networks": []},
        });
        assert!(
            !dispatch(request(&users_file, group.clone()), &state)
                .await
                .ok
        );
        std::fs::write(
            &users_file,
            "[group:staff]\nbandwidth_limit_mbps=25\nmax_sessions=2\nallowed_networks=\n",
        )
        .unwrap();
        let reply = dispatch(request(&users_file, group), &state).await;
        assert!(reply.ok, "{:?}", reply.error);
        let absent = serde_json::json!({"group_name": "staff", "expected_group": null});
        assert!(
            !dispatch(request(&users_file, absent.clone()), &state)
                .await
                .ok
        );
        std::fs::write(&users_file, "").unwrap();
        let reply = dispatch(request(&users_file, absent), &state).await;
        assert!(reply.ok, "{:?}", reply.error);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn worker_reloads_group_through_control_socket_on_default_runtime() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let users_file = directory.path().join("users.conf");
        let config_path = directory.path().join("server.conf");
        let raw = format!(
            "[auth]\nusers_file={}\n[profile:p]\nbind.port=443\n",
            users_file.display()
        );
        std::fs::write(&config_path, &raw).unwrap();
        std::fs::write(
            &users_file,
            "[group:staff]\nbandwidth_limit_mbps=25\nmax_sessions=2\nallowed_networks=\n",
        )
        .unwrap();
        let config = crate::config::parse_server_config(&raw).unwrap();
        let state = super::super::test_api_state(config, &config_path);
        let (server, mut client) = tokio::net::UnixStream::pair().unwrap();
        let worker_state = state.clone();
        let task = tokio::spawn(async move { handle_control(server, worker_state).await });
        let request = serde_json::json!({
            "cmd": "reload-user-state",
            "user_state": {
                "users_file": users_file,
                "group_name": "staff",
                "expected_group": {
                    "bandwidth_limit_mbps": 25,
                    "max_sessions": 2,
                    "allowed_networks": [],
                },
            },
        });
        control_io::write_line(&mut client, &request.to_string(), MAX_REQUEST, IO_TIMEOUT)
            .await
            .unwrap();
        let response = control_io::read_line(&mut client, MAX_RESPONSE, RESPONSE_TIMEOUT)
            .await
            .unwrap()
            .unwrap();
        task.await.unwrap().unwrap();
        let reply: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(reply["ok"], true, "{reply}");
        assert_eq!(
            state.users_db.read().await.groups["staff"].bandwidth_limit_mbps,
            Some(25)
        );
    }

    #[tokio::test]
    async fn legacy_worker_retries_a_shifted_page_boundary() {
        use serde_json::{json, Value};

        let dir = std::env::temp_dir().join(format!(
            "qeli-session-pages-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("control.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let worker = tokio::spawn(async move {
            for (page, ids) in [(1, 1..201), (2, 200..201), (1, 0..200), (2, 200..201)] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = control_io::read_line(&mut stream, MAX_REQUEST, IO_TIMEOUT)
                    .await
                    .unwrap()
                    .unwrap();
                let request: Value = serde_json::from_str(&request).unwrap();
                assert_eq!(request["cmd"], "list-clients");
                assert_eq!(request["page"], page);
                assert_eq!(request["per_page"], LEGACY_CLIENT_PAGE_SIZE);
                assert_eq!(request["client_profile"], "vpn");
                let clients: Vec<_> = ids
                    .map(|id| json!({"profile":"vpn","session_id":id.to_string()}))
                    .collect();
                let reply = json!({
                    "ok": true,
                    "clients": clients,
                    "message": json!({"page":page,"per_page":LEGACY_CLIENT_PAGE_SIZE,"pages":2,"total":201}).to_string()
                });
                control_io::write_line(&mut stream, &reply.to_string(), MAX_RESPONSE, IO_TIMEOUT)
                    .await
                    .unwrap();
            }
        });
        let rows = legacy_client_rows(path.to_str().unwrap(), Some("vpn"))
            .await
            .unwrap();
        assert_eq!(rows.len(), 201);
        assert_eq!(rows[0]["session_id"], "0");
        assert_eq!(rows[200]["session_id"], "200");
        worker.await.unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn reset_failure_message_distinguishes_publication_from_rollback() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-reset-message-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("usage.json");
        let error = crate::util::write_atomic_test_sync_failure(&path, b"{}")
            .unwrap_err()
            .context("usage reset");
        let message = usage_reset_failure(&error);
        assert!(message.contains("was published"));
        assert!(message.contains("durability could not be confirmed"));
        assert!(message.contains("injected directory I/O failure"));
        assert!(!message.contains("was not reset"));
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
        let before = usage_reset_failure(&anyhow::anyhow!("preparation failed"));
        assert!(before.contains("was not reset"));
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    fn parse(json: &str) -> Result<Request, serde_json::Error> {
        serde_json::from_str::<Request>(json)
    }

    #[test]
    fn runtime_mutation_materializes_and_keeps_an_inline_user_override() {
        let mut config = crate::config::server::ServerConfig::default();
        config.auth.users.push(crate::config::users::UserEntry {
            username: "inline-alice".to_string(),
            password_hash: "hash".to_string(),
            enabled: true,
            ..Default::default()
        });
        let mut external = UsersDb::default();

        let user = external_or_inline_user(&mut external, &config, "inline-alice")
            .expect("inline user must be materialized as a file override");
        user.enabled = false;
        let effective = crate::server::effective_users_from_external(&config, external)
            .expect("override union must remain valid");

        assert_eq!(effective.users.len(), 1);
        assert_eq!(effective.users[0].username, "inline-alice");
        assert!(
            !effective.users[0].enabled,
            "external override must keep precedence over the inline entry"
        );
    }

    #[tokio::test]
    async fn guarded_usage_reset_preserves_counters_after_account_replacement() {
        use crate::config::users::UserEntry;
        use std::sync::atomic::AtomicU64;

        let directory = crate::api_tokens::tests::TestDirectory::new();
        let mut state = crate::server::test_api_state(
            crate::config::server::ServerConfig::default(),
            &directory.path().join("server.conf"),
        );
        Arc::get_mut(&mut state).unwrap().usage = Arc::new(
            crate::server::usage::UsageStore::load(
                directory.path().join("usage.json").to_str().unwrap(),
            )
            .unwrap(),
        );
        let original = UserEntry {
            username: "alice".into(),
            enabled: true,
            usage_id: Some(UserEntry::new_usage_id()),
            ..Default::default()
        };
        let replacement = UserEntry {
            usage_id: Some(UserEntry::new_usage_id()),
            ..original.clone()
        };
        let key = replacement.usage_account_key();
        state.usage.track(
            1,
            &key,
            Arc::new(AtomicU64::new(123)),
            Arc::new(AtomicU64::new(0)),
        );
        state.users_db.write().await.users = vec![replacement.clone()];
        let command = |account: &UserEntry| {
            parse(
                &serde_json::json!({
                    "cmd": "reset-current-usage",
                    "username": "alice",
                    "expected_users_file": state.config.auth.users_file,
                    "expected_user_revision": crate::web::api::user_revision(account),
                })
                .to_string(),
            )
            .unwrap()
        };

        assert!(!dispatch(command(&original), &state).await.ok);
        assert_eq!(state.usage.used_down(&key), 123);
        assert!(dispatch(command(&replacement), &state).await.ok);
        assert_eq!(state.usage.used_down(&key), 0);
    }

    #[tokio::test]
    async fn quota_patch_requires_the_worker_to_use_the_saved_auth_path() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let live = directory.path().join("live-users.conf");
        let saved = directory.path().join("saved-users.conf");
        let db = UsersDb {
            users: vec![crate::config::users::UserEntry {
                username: "alice".into(),
                password_hash: "hash".into(),
                enabled: true,
                data_limit_gb: 10,
                ..Default::default()
            }],
            ..Default::default()
        };
        let original = db.to_ini_string();
        std::fs::write(&live, &original).unwrap();
        std::fs::write(&saved, &original).unwrap();
        let mut config = crate::config::server::ServerConfig::default();
        config.auth.users_file = live.to_str().unwrap().into();
        let state = crate::server::test_api_state(config, &directory.path().join("server.conf"));
        let request = |path: &std::path::Path, revision: &str| {
            parse(
                &serde_json::json!({
                    "cmd": "patch-current-limit",
                    "username": "alice",
                    "limit_patch": { "data_limit_gb": 30 },
                    "limit_users_file": path,
                    "expected_user_revision": revision,
                })
                .to_string(),
            )
            .unwrap()
        };

        let revision = crate::web::api::user_revision(&db.users[0]);
        assert!(!dispatch(request(&saved, &revision), &state).await.ok);
        assert!(!dispatch(request(&live, &"a".repeat(64)), &state).await.ok);
        assert_eq!(std::fs::read_to_string(&live).unwrap(), original);
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), original);
        let response = dispatch(request(&live, &revision), &state).await;
        assert!(response.ok);
        let db = UsersDb::load(&live).unwrap();
        assert_eq!(db.users[0].data_limit_gb, 30);
        assert_eq!(
            response.message.unwrap(),
            crate::web::api::user_revision(&db.users[0])
        );
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), original);
    }

    #[tokio::test]
    async fn control_mutations_use_accepted_inline_auth_instead_of_startup_users() {
        use crate::config::users::UserEntry;
        let dir = std::env::temp_dir().join(format!(
            "qeli-control-live-inline-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let users_file = dir.join("users.conf");
        std::fs::write(&users_file, "").unwrap();
        let mut config = crate::config::server::ServerConfig::default();
        config.auth.users_file = users_file.to_string_lossy().into_owned();
        config.auth.users.push(UserEntry {
            username: "removed-inline".into(),
            password_hash: "x".into(),
            enabled: true,
            ..Default::default()
        });
        let state = crate::server::test_api_state(config, &dir.join("server.conf"));
        let new_user = UserEntry {
            username: "new-inline".into(),
            password_hash: "y".into(),
            enabled: true,
            ..Default::default()
        };
        state.live_auth_config.write().await.users = vec![new_user.clone()];
        state.users_db.write().await.users = vec![new_user];
        for cmd in [
            "enable-user",
            "disable-user",
            "set-limit",
            "set-bandwidth",
            "patch-limit",
        ] {
            let request = parse(&format!(
                r#"{{"cmd":"{cmd}","username":"removed-inline","mbps":7,"data_limit_gb":9,"limit_patch":{{"data_limit_gb":9}}}}"#
            ))
            .unwrap();
            assert!(
                !dispatch(request, &state).await.ok,
                "{cmd} resurrected an account"
            );
            assert!(!UsersDb::load(&users_file)
                .unwrap()
                .users
                .iter()
                .any(|u| u.username == "removed-inline"));
            let request = parse(&format!(
                r#"{{"cmd":"{cmd}","username":"new-inline","mbps":7,"data_limit_gb":9,"limit_patch":{{"data_limit_gb":9}}}}"#
            ))
            .unwrap();
            assert!(
                dispatch(request, &state).await.ok,
                "{cmd} ignored the accepted inline account"
            );
        }
        let db = UsersDb::load(&users_file).unwrap();
        let user = &db.users[0];
        assert_eq!(user.username, "new-inline");
        assert!(!user.enabled);
        assert_eq!(user.data_limit_gb, 9);
        assert_eq!(user.bandwidth.limit_mbps, 7);
        // The next patch must merge the file's latest value, not the worker's
        // earlier in-memory copy or the browser's old form.
        let mut fresh = db.clone();
        fresh.users[0].expire_at = Some(1800000000);
        std::fs::write(&users_file, fresh.to_ini_string()).unwrap();
        let request = parse(
            r#"{"cmd":"patch-limit","username":"new-inline","limit_patch":{"data_limit_gb":11}}"#,
        )
        .unwrap();
        assert!(dispatch(request, &state).await.ok);
        let mut fresh = UsersDb::load(&users_file).unwrap();
        assert_eq!(fresh.users[0].expire_at, Some(1800000000));
        fresh.users[0].data_limit_gb = 99;
        std::fs::write(&users_file, fresh.to_ini_string()).unwrap();
        let request = parse(
            r#"{"cmd":"patch-limit","username":"new-inline","limit_patch":{"expire_at":null}}"#,
        )
        .unwrap();
        assert!(dispatch(request, &state).await.ok);
        let fresh = UsersDb::load(&users_file).unwrap();
        assert_eq!(fresh.users[0].data_limit_gb, 99);
        assert_eq!(fresh.users[0].expire_at, None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn full_command_parses_all_fields() {
        let r = parse(
            r#"{"cmd":"set-limit","username":"alice","profile":"tcp","mbps":50,
                "data_limit_gb":100,"expire_at":1234567890,"ip":"1.2.3.4"}"#,
        )
        .unwrap();
        assert_eq!(r.cmd, "set-limit");
        assert_eq!(r.username, "alice");
        assert_eq!(r.profile, "tcp");
        assert_eq!(r.mbps, 50);
        assert_eq!(r.data_limit_gb, 100);
        assert_eq!(r.expire_at, Some(1234567890));
        assert_eq!(r.ip, "1.2.3.4");
    }

    #[test]
    fn minimal_command_applies_defaults() {
        // Only `cmd` is required; every other field is #[serde(default)].
        let r = parse(r#"{"cmd":"list-clients"}"#).unwrap();
        assert_eq!(r.cmd, "list-clients");
        assert_eq!(r.username, "");
        assert_eq!(r.profile, "");
        assert_eq!(r.mbps, 0);
        assert_eq!(r.data_limit_gb, 0);
        assert_eq!(r.expire_at, None);
        assert_eq!(r.ip, "");
    }

    #[test]
    fn limit_patch_preserves_unspecified_fields_and_allows_explicit_clear() {
        let mut user = crate::config::users::UserEntry {
            data_limit_gb: 20,
            expire_at: Some(1800000000),
            ..Default::default()
        };
        let patch = serde_json::json!({"data_limit_gb": 0});
        validate_limit_patch(&patch).unwrap();
        apply_limit_patch(&mut user, &patch);
        assert_eq!(user.data_limit_gb, 0);
        assert_eq!(user.expire_at, Some(1800000000));
        user.data_limit_gb = 40; // another accepted edit before expiry update
        let patch = serde_json::json!({"expire_at": null});
        validate_limit_patch(&patch).unwrap();
        apply_limit_patch(&mut user, &patch);
        assert_eq!(user.data_limit_gb, 40);
        assert_eq!(user.expire_at, None);
        for invalid in [
            serde_json::json!({}),
            serde_json::json!({"data_limit_gb":null}),
            serde_json::json!({"data_limit_gb":-1}),
            serde_json::json!({"expire_at":"never"}),
            serde_json::json!({"expire_at":0}),
            serde_json::json!({"unknown":true}),
        ] {
            assert!(validate_limit_patch(&invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn every_dispatch_verb_parses() {
        // The protocol must accept each verb the dispatcher handles (control.rs match).
        for cmd in [
            "list-clients",
            "list-blocked",
            "roaming-stats",
            "queue-stats",
            "tun-stats",
            "kick",
            "kick-reconnect",
            "disable-user",
            "set-limit",
            "reset-usage",
            "enable-user",
            "set-bandwidth",
            "show-routes",
            "unblock",
            "unblock-all",
        ] {
            let r = parse(&format!(r#"{{"cmd":"{cmd}"}}"#))
                .unwrap_or_else(|e| panic!("verb {cmd:?} must parse: {e}"));
            assert_eq!(r.cmd, cmd);
        }
    }

    #[test]
    fn missing_cmd_is_an_error_not_a_panic() {
        assert!(parse(r#"{"username":"bob"}"#).is_err());
    }

    #[test]
    fn unknown_fields_are_ignored() {
        // No deny_unknown_fields — a newer client sending an extra field must not
        // break an older server (forward compatibility).
        let r = parse(r#"{"cmd":"kick","username":"x","future_field":true}"#).unwrap();
        assert_eq!(r.cmd, "kick");
        assert_eq!(r.username, "x");
    }

    #[test]
    fn malformed_and_wrong_typed_input_errors_cleanly() {
        assert!(parse(r#"{"cmd":"set-limit","mbps":"lots"}"#).is_err()); // mbps must be u32
        assert!(parse(r#"not json at all"#).is_err());
        assert!(parse(r#"{"cmd":123}"#).is_err()); // cmd must be a string
        assert!(parse(r#"{"cmd":"kick","mbps":-1}"#).is_err()); // u32 can't be negative
    }

    #[test]
    fn expire_at_accepts_null_and_negative() {
        assert_eq!(
            parse(r#"{"cmd":"disable-user","expire_at":null}"#)
                .unwrap()
                .expire_at,
            None
        );
        // A negative epoch parses (i64); the value layer, not the parser, judges it.
        assert_eq!(
            parse(r#"{"cmd":"disable-user","expire_at":-5}"#)
                .unwrap()
                .expire_at,
            Some(-5)
        );
    }

    #[test]
    fn response_omits_none_fields() {
        // skip_serializing_if keeps the wire minimal — an ok reply is just {"ok":true}.
        let r = Response {
            ok: true,
            error: None,
            clients: None,
            message: None,
        };
        assert_eq!(serde_json::to_string(&r).unwrap(), r#"{"ok":true}"#);
    }

    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            use std::os::unix::fs::DirBuilderExt;
            let path = std::env::temp_dir().join(format!(
                "qeli-ctrl-test-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
            Self(path)
        }
        fn socket(&self) -> std::path::PathBuf {
            self.0.join("control.sock")
        }
        fn state(&self) -> Arc<ServerState> {
            crate::server::test_api_state(
                crate::config::server::ServerConfig::default(),
                &self.0.join("server.conf"),
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn control_shutdown_drains_accepted_mutation_and_holds_lease() {
        let fixture = Fixture::new();
        let path = fixture.socket();
        let state = fixture.state();
        let tracker_guard = state.failed_auth.lock().await;
        let mut owned = ControlSocket::bind(&path).unwrap();
        let listener = owned.listener.take().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let handler_state = state.clone();
        let task = tokio::spawn(async move {
            let result = run_control_server(handler_state, listener, stop_rx).await;
            drop(owned);
            result
        });
        let mut peer = tokio::net::UnixStream::connect(&path).await.unwrap();
        control_io::write_line(
            &mut peer,
            r#"{"cmd":"unblock-all"}"#,
            MAX_REQUEST,
            IO_TIMEOUT,
        )
        .await
        .unwrap();
        tokio::time::timeout(IO_TIMEOUT, async {
            while Arc::strong_count(&state) < 3 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        stop_tx.send(true).unwrap();
        // The handler cannot complete while its mutation lock is held.
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        assert!(ControlSocket::bind(&path).is_err());
        drop(tracker_guard);
        let response = control_io::read_line(&mut peer, MAX_RESPONSE, IO_TIMEOUT)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&response).unwrap()["ok"],
            true
        );
        tokio::time::timeout(IO_TIMEOUT, task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(Arc::strong_count(&state), 1);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn control_shutdown_at_capacity_joins_all_handlers() {
        let fixture = Fixture::new();
        let path = fixture.socket();
        let state = fixture.state();
        let mut owned = ControlSocket::bind(&path).unwrap();
        let listener = owned.listener.take().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let handler_state = state.clone();
        let task = tokio::spawn(async move {
            let result = run_control_server(handler_state, listener, stop_rx).await;
            drop(owned);
            result
        });
        let mut peers = Vec::new();
        for _ in 0..16 {
            peers.push(tokio::net::UnixStream::connect(&path).await.unwrap());
        }
        tokio::time::timeout(IO_TIMEOUT, async {
            while Arc::strong_count(&state) < 18 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        stop_tx.send(true).unwrap();
        drop(peers);
        tokio::time::timeout(IO_TIMEOUT, task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(Arc::strong_count(&state), 1);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn control_closed_owner_stops_before_accepting() {
        let fixture = Fixture::new();
        let path = fixture.socket();
        let mut owned = ControlSocket::bind(&path).unwrap();
        let listener = owned.listener.take().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        drop(stop_tx);
        tokio::time::timeout(
            IO_TIMEOUT,
            run_control_server(fixture.state(), listener, stop_rx),
        )
        .await
        .unwrap()
        .unwrap();
        drop(owned);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn journal_metadata_crosses_the_real_control_socket_without_changing_legacy_replies() {
        let directory = crate::api_tokens::tests::TestDirectory::new();
        let file = directory.path().join("users.conf");
        std::fs::write(
            &file,
            "[user:alice]\nenabled = true\nbandwidth.limit_mbps = 15\n",
        )
        .unwrap();
        let mut config = crate::config::server::ServerConfig::default();
        config.auth.users_file = file.to_string_lossy().into_owned();
        let state = crate::server::test_api_state(config, &directory.path().join("server.conf"));
        for (requested, before, after) in [(false, 15, 20), (true, 20, 25)] {
            let (server, mut client) = tokio::net::UnixStream::pair().unwrap();
            let task = tokio::spawn(handle_control(server, state.clone()));
            let request = serde_json::json!({"cmd":"set-bandwidth", "username":"alice", "mbps":after, "journal_changes":requested});
            control_io::write_line(&mut client, &request.to_string(), MAX_REQUEST, IO_TIMEOUT)
                .await
                .unwrap();
            let response = control_io::read_line(&mut client, MAX_RESPONSE, RESPONSE_TIMEOUT)
                .await
                .unwrap()
                .unwrap();
            task.await.unwrap().unwrap();
            let reply: serde_json::Value = serde_json::from_str(&response).unwrap();
            assert_eq!(reply["ok"], true);
            if requested {
                let change = reply["_journal_changes"]["changes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|c| c["field"] == "[user:alice] bandwidth.limit_mbps")
                    .unwrap();
                assert_eq!(change["before"], before.to_string());
                assert_eq!(change["after"], after.to_string());
            } else {
                assert!(reply.get("_journal_changes").is_none());
            }
        }
    }
}
