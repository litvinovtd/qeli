//! Optional, non-authoritative history. Only the supervisor writes this database.
//! Accounting, quotas, session counters and the packet path remain independent.
use super::{metrics::Point, usage::UserUsage};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex, OnceLock,
};
use std::time::Duration;

const DB_PATH: &str = "/var/lib/qeli/statistics.sqlite3";
const DAY: u64 = 86400;
const MIB: u64 = 1024 * 1024;
const DEFAULT_MAX_MIB: u64 = 256;
const RESERVE_BYTES: u64 = 64 * MIB;
const MAX_WAL_BYTES: u64 = 32 * MIB;

fn database_limit() -> Result<u64> {
    let mib = match std::env::var("QELI_STATISTICS_MAX_MIB") {
        Ok(value) => value
            .parse::<u64>()
            .context("Invalid QELI_STATISTICS_MAX_MIB")?,
        Err(std::env::VarError::NotPresent) => DEFAULT_MAX_MIB,
        Err(error) => return Err(error.into()),
    };
    anyhow::ensure!(
        (16..=4096).contains(&mib),
        "Statistics size limit must be 16–4096 MiB"
    );
    Ok(mib * MIB)
}

fn apply_storage_limit(c: &Connection, bytes: u64) -> Result<()> {
    let page_size: u64 = c.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    anyhow::ensure!(page_size > 0, "Invalid SQLite page size");
    // SQLite cannot reduce max_page_count below the current number of pages.
    // An existing large file can be pruned but cannot grow further.
    let page_limit = bytes / page_size;
    c.query_row(&format!("PRAGMA max_page_count={page_limit}"), [], |row| {
        row.get::<_, u64>(0)
    })?;
    c.pragma_update(None, "wal_autocheckpoint", 256)?;
    c.pragma_update(None, "journal_size_limit", MAX_WAL_BYTES)?;
    Ok(())
}

fn check_write_space(path: &Path, c: &Connection) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut fs = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: name is a NUL-terminated pathname and fs points to output storage.
    if unsafe { libc::statvfs(name.as_ptr(), fs.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: successful statvfs initialized the structure.
    let fs = unsafe { fs.assume_init() };
    let available = (fs.f_bavail as u128) * (fs.f_frsize as u128);
    anyhow::ensure!(
        available >= u128::from(RESERVE_BYTES),
        "Statistics storage has less than 64 MiB free"
    );
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    let wal = PathBuf::from(wal);
    if wal.metadata().is_ok_and(|m| m.len() >= MAX_WAL_BYTES) {
        let busy: u32 = c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
        anyhow::ensure!(
            busy == 0 && !wal.metadata().is_ok_and(|m| m.len() >= MAX_WAL_BYTES),
            "Statistics WAL cannot be checkpointed; recording paused"
        );
    }
    Ok(())
}
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS settings_meta (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, recording_since INTEGER);
CREATE TABLE IF NOT EXISTS session_health (id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL,
    observing_since INTEGER NOT NULL, last_seen INTEGER NOT NULL, dropped INTEGER NOT NULL,
    gap_from INTEGER, gap_to INTEGER);
CREATE TABLE IF NOT EXISTS host (
    resolution INTEGER NOT NULL, t INTEGER NOT NULL, metric TEXT NOT NULL,
    total REAL NOT NULL, samples INTEGER NOT NULL, peak REAL NOT NULL,
    PRIMARY KEY (resolution,t,metric)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS users (
    resolution INTEGER NOT NULL, t INTEGER NOT NULL, account_key TEXT NOT NULL, username TEXT NOT NULL,
    down INTEGER NOT NULL, up INTEGER NOT NULL, sessions INTEGER NOT NULL,
    discontinuities INTEGER NOT NULL,
    PRIMARY KEY (resolution,t,account_key)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT NOT NULL, started INTEGER NOT NULL, ended INTEGER NOT NULL,
    username TEXT NOT NULL, account_key TEXT NOT NULL, profile TEXT NOT NULL, down INTEGER NOT NULL, up INTEGER NOT NULL,
    PRIMARY KEY (session_id,started,profile,account_key)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS users_account_resolution_t ON users(account_key,resolution,t);
CREATE INDEX IF NOT EXISTS sessions_ended ON sessions(ended);
CREATE INDEX IF NOT EXISTS sessions_user_ended ON sessions(account_key,ended DESC,session_id DESC,started DESC,profile DESC);";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    pub enabled: bool,
    pub raw_hours: u32,
    pub minute_days: u32,
    pub five_minute_days: u32,
    pub user_five_minute_days: u32,
    pub user_daily_days: u32,
    pub session_days: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            raw_hours: 1,
            minute_days: 30,
            five_minute_days: 365,
            user_five_minute_days: 30,
            user_daily_days: 365,
            session_days: 30,
        }
    }
}

impl Settings {
    fn validate(self) -> Result<Self> {
        anyhow::ensure!(
            (1..=24).contains(&self.raw_hours),
            "Raw retention must be 1–24 hours"
        );
        for days in [self.minute_days, self.user_five_minute_days] {
            anyhow::ensure!(
                (1..=90).contains(&days),
                "Detailed retention must be 1–90 days"
            );
        }
        for days in [
            self.five_minute_days,
            self.user_daily_days,
            self.session_days,
        ] {
            anyhow::ensure!(
                (1..=730).contains(&days),
                "Long retention must be 1–730 days"
            );
        }
        Ok(self)
    }
}

/// Bounded, well-defined dashboard intervals; the historic API without a
/// period continues returning the original five-minute live ring.
pub(crate) fn period_resolution(period: u64) -> Option<(u64, u64)> {
    match period {
        900 => Some((1, 3)),
        3600 => Some((1, 10)),
        21600 => Some((60, 60)),
        86400 => Some((300, 300)),
        _ => None,
    }
}

fn now() -> u64 {
    super::usage::now_unix().max(0) as u64
}
fn bucket(t: u64, step: u64) -> u64 {
    t / step * step
}
fn cutoff(t: u64, window: u64, step: u64) -> u64 {
    bucket(t.saturating_sub(window), step)
}

fn open(path: &Path) -> Result<Connection> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let created = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e.into()),
    };
    anyhow::ensure!(
        std::fs::symlink_metadata(path)?.file_type().is_file(),
        "Statistics path must be a regular file"
    );
    let c = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    c.busy_timeout(Duration::from_secs(2))?;
    // Schema evolution is deliberately independent of VPN configuration.
    let version: u32 = c.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    anyhow::ensure!(version <= 1, "Unsupported statistics database version");
    // New databases reclaim expired pages incrementally. Existing databases
    // retain their format until an explicit, offline SQLite maintenance pass.
    if created || version == 0 {
        c.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
    }
    apply_storage_limit(&c, database_limit()?)?;
    c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;
    c.execute_batch(SCHEMA)?;
    c.pragma_update(None, "user_version", 1)?;
    Ok(c)
}

struct Inner {
    path: Option<PathBuf>,
    connection: Option<Connection>,
    settings: Settings,
    revision: u64,
    recording_since: Option<u64>,
    enabled_at: u64,
    last_written: Option<u64>,
    last_pruned: u64,
    baseline: HashMap<String, UserUsage>,
    error: Option<String>,
}

/// Enabled is a cheap sampler-side load. All SQLite calls are made on
/// blocking tasks, serialised by the mutex; never from an async reactor or
/// a data-plane worker.
pub(crate) struct Statistics {
    enabled: AtomicBool,
    inner: Mutex<Inner>,
}

impl Default for Statistics {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            inner: Mutex::new(Inner {
                path: None,
                connection: None,
                settings: Settings::default(),
                revision: 0,
                recording_since: None,
                enabled_at: 0,
                last_written: None,
                last_pruned: 0,
                baseline: HashMap::new(),
                error: None,
            }),
        }
    }
}

impl Statistics {
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub fn configure(&self) -> Result<()> {
        self.configure_path(database_path())
    }

    fn configure_path(&self, path: PathBuf) -> Result<()> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        anyhow::ensure!(
            path.is_absolute() && path.file_name().is_some(),
            "Invalid statistics path"
        );
        inner.path = Some(path.clone());
        // A disabled, fresh installation must not create a database at all.
        let result = (|| -> Result<()> {
            if !path.try_exists()? {
                return Ok(());
            }
            let c = open(&path)?;
            let value: Option<String> = c
                .query_row("SELECT value FROM settings WHERE id=1", [], |row| {
                    row.get(0)
                })
                .optional()?;
            let settings = match value {
                Some(v) => serde_json::from_str::<Settings>(&v)?.validate()?,
                None => Settings::default(),
            };
            inner.connection = Some(c);
            inner.settings = settings;
            let (revision, recording_since) = inner
                .connection
                .as_ref()
                .unwrap()
                .query_row(
                    "SELECT revision,recording_since FROM settings_meta WHERE id=1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?
                .unwrap_or((0, None));
            inner.revision = revision;
            inner.recording_since = recording_since;
            inner.enabled_at = now();
            self.enabled.store(settings.enabled, Ordering::Release);
            Ok(())
        })();
        if let Err(ref e) = result {
            inner.error = Some(e.to_string());
        }
        result
    }

    pub fn status(&self) -> Result<Value> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        Ok(
            json!({"ok":true,"settings":inner.settings,"error":inner.error,
            "database_exists":inner.connection.is_some(),"revision":inner.revision,
            "session_quality":session_quality(&inner, now())?}),
        )
    }

    pub fn save(&self, settings: Settings, expected_revision: u64) -> Result<Value> {
        let settings = settings.validate()?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        if expected_revision != inner.revision {
            return Ok(
                json!({"ok":false,"kind":"statistics_revision_conflict","error":"Statistics settings changed. Reload before saving.",
                "settings":inner.settings,"revision":inner.revision}),
            );
        }
        let path = inner
            .path
            .clone()
            .context("Statistics are not initialised")?;
        if inner.connection.is_none() {
            // Refuse to overwrite a previously unreadable database.
            anyhow::ensure!(
                inner.error.is_none(),
                "Existing statistics database cannot be opened"
            );
            if !settings.enabled && settings == Settings::default() {
                return Ok(
                    json!({"ok":true,"settings":settings,"revision":inner.revision,"database_exists":false}),
                );
            }
            inner.connection = Some(open(&path)?);
        }
        let toggled = inner.settings.enabled != settings.enabled;
        let revision = inner
            .revision
            .checked_add(1)
            .context("Statistics revision exhausted")?;
        let recording_since = if toggled {
            settings.enabled.then(now)
        } else {
            inner.recording_since
        };
        let c = inner
            .connection
            .as_mut()
            .context("Statistics database unavailable")?;
        if settings.enabled {
            check_write_space(&path, c)?;
        }
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute("INSERT INTO settings (id,value,generation) VALUES (1,?1,1) ON CONFLICT(id) DO UPDATE SET
            value=excluded.value,generation=generation+?2",
            params![serde_json::to_string(&settings)?,u32::from(toggled)])?;
        tx.execute("INSERT INTO settings_meta VALUES (1,?1,?2) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,recording_since=excluded.recording_since",
            params![revision,recording_since])?;
        tx.commit()?;
        if toggled {
            inner.enabled_at = now();
            inner.last_written = None;
            inner.baseline.clear();
        }
        inner.settings = settings;
        inner.revision = revision;
        inner.recording_since = recording_since;
        inner.error = None;
        // Prune according to changed retention on the next enabled batch.
        inner.last_pruned = 0;
        self.enabled.store(settings.enabled, Ordering::Release);
        Ok(json!({"ok":true,"settings":settings,"revision":revision,"database_exists":true}))
    }

    pub fn record(
        &self,
        points: &[Point],
        users: Option<HashMap<String, UserUsage>>,
        t: u64,
    ) -> Result<()> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        if !inner.settings.enabled {
            return Ok(());
        }
        let settings = inner.settings;
        let start = inner.enabled_at;
        let previous = inner.last_written;
        let prune = t.saturating_sub(inner.last_pruned) >= 60;
        let mut latest = previous;
        let user_deltas = users
            .as_ref()
            .map(|snapshot| usage_deltas(&inner.baseline, snapshot));
        let path = inner.path.clone().context("Statistics path unavailable")?;
        let c = inner
            .connection
            .as_mut()
            .context("Statistics database unavailable")?;
        let mut pruned = false;
        let result = (|| -> Result<()> {
            check_write_space(&path, c)?;
            // Commit retention independently. A full history file must not
            // roll back deletions merely because a later insert fails.
            if prune {
                let tx = c.transaction()?;
                prune_history(&tx, settings, t)?;
                tx.commit()?;
                c.execute_batch("PRAGMA incremental_vacuum(128);")?;
                pruned = true;
            }
            let tx = c.transaction()?;
            for p in points
                .iter()
                .filter(|p| p.t >= start && p.t <= t && previous.is_none_or(|last| p.t > last))
            {
                write_point(&tx, p)?;
                latest = Some(latest.map_or(p.t, |last| last.max(p.t)));
            }
            if let Some(deltas) = &user_deltas {
                for (account, down, up, sessions, gap) in deltas {
                    let user = account
                        .strip_prefix('\0')
                        .and_then(|v| v.rsplit_once(':'))
                        .map(|(name, _)| name)
                        .unwrap_or(account);
                    for step in [300, DAY] {
                        tx.execute("INSERT INTO users VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
                          ON CONFLICT(resolution,t,account_key) DO UPDATE SET down=down+excluded.down,up=up+excluded.up,
                          sessions=sessions+excluded.sessions,discontinuities=discontinuities+excluded.discontinuities",
                          params![step,bucket(t,step),account,user,sql_count(*down),sql_count(*up),sql_count(*sessions),*gap])?;
                    }
                }
            }
            tx.commit()?;
            Ok(())
        })();
        if pruned {
            inner.last_pruned = t;
        }
        match result {
            Ok(()) => {
                inner.last_written = latest;
                if let Some(users) = users {
                    inner.baseline = users;
                }
                inner.error = None;
                Ok(())
            }
            Err(error) => {
                let message = error.to_string();
                if inner.error.as_deref() != Some(message.as_str()) {
                    log::warn!("Statistics history unavailable: {error}");
                }
                inner.error = Some(message);
                Err(error)
            }
        }
    }

    pub fn history(&self, period: u64, t: u64) -> Result<Value> {
        let (resolution, step) = period_resolution(period).context("Unsupported history period")?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        let mut points = BTreeMap::<u64, Value>::new();
        if let Some(c) = &inner.connection {
            let mut query=c.prepare("SELECT (t / ?1)*?1, metric, SUM(total)/SUM(samples), MAX(peak)
                FROM host WHERE resolution=?2 AND t>=?3 AND t<=?4 GROUP BY (t / ?1), metric ORDER BY 1")?;
            let rows = query.query_map(
                params![step, resolution, cutoff(t, period, resolution), t],
                |row| {
                    Ok((
                        row.get::<_, u64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, f64>(2)?,
                        row.get::<_, f64>(3)?,
                    ))
                },
            )?;
            for row in rows {
                let (time, key, mean, peak) = row?;
                let p = points.entry(time).or_insert_with(|| {
                    json!({"t":time,
                    "tunnel_available":false,"cpu_available":false,"mem_available":false})
                });
                p[&key] = json!(mean);
                p[format!("peak_{key}")] = json!(peak);
                match key.as_str() {
                    "up_mbps" | "down_mbps" => p["tunnel_available"] = json!(true),
                    "cpu_pct" => p["cpu_available"] = json!(true),
                    "mem_pct" => p["mem_available"] = json!(true),
                    _ => {}
                }
            }
        }
        Ok(
            json!({"ok":true,"points":points.into_values().collect::<Vec<_>>(),
            "step_secs":step,"recording":inner.settings.enabled,"period_secs":period,"until":t}),
        )
    }

    pub fn session_history(
        &self,
        account_key: &str,
        since: u64,
        until: u64,
        limit: u32,
        offset: u32,
    ) -> Result<Value> {
        anyhow::ensure!(
            (1..=100).contains(&limit) && offset <= 100_000 && since <= until,
            "Invalid session history range"
        );
        let inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        let mut rows = Vec::new();
        if let Some(c) = &inner.connection {
            let mut query = c.prepare(
                "SELECT session_id,profile,started,ended,down,up
                FROM sessions WHERE account_key=?1 AND ended>=?2 AND ended<=?3
                ORDER BY ended DESC,session_id DESC,started DESC,profile DESC LIMIT ?4 OFFSET ?5",
            )?;
            let result =
                query.query_map(params![account_key, since, until, limit + 1, offset], |r| {
                    Ok(json!({
                        "session_id":r.get::<_,String>(0)?,"profile":r.get::<_,String>(1)?,
                        "started":r.get::<_,u64>(2)?,"ended":r.get::<_,u64>(3)?,
                        "down_bytes":r.get::<_,u64>(4)?,"up_bytes":r.get::<_,u64>(5)?
                    }))
                })?;
            for row in result {
                rows.push(row?);
            }
        }
        let has_more = rows.len() > limit as usize;
        rows.truncate(limit as usize);
        Ok(
            json!({"ok":true,"sessions":rows,"has_more":has_more,"recording":inner.settings.enabled,
                "session_quality":session_quality(&inner, now())?}),
        )
    }

    /// Optional traffic observations, independent of completed-session totals
    /// and of authoritative accounting. Bucket boundaries are returned explicitly.
    pub fn user_traffic_history(&self, account_key: &str, since: u64, until: u64) -> Result<Value> {
        anyhow::ensure!(
            since <= until && until - since <= 730 * DAY,
            "Invalid traffic history range"
        );
        let (resolution, step) = if until - since <= DAY {
            (300, 3600)
        } else {
            (DAY, DAY)
        };
        let inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        let mut points = BTreeMap::<u64, (u64, u64, u64, u64)>::new();
        if let Some(c) = &inner.connection {
            let mut query = c.prepare(
                "SELECT t,down,up,sessions,discontinuities FROM users
                 WHERE resolution=?1 AND account_key=?2 AND t>=?3 AND t<=?4 ORDER BY t",
            )?;
            let rows = query.query_map(params![resolution, account_key, since, until], |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    r.get::<_, u64>(1)?,
                    r.get::<_, u64>(2)?,
                    r.get::<_, u64>(3)?,
                    r.get::<_, u64>(4)?,
                ))
            })?;
            for row in rows {
                let (t, down, up, sessions, gaps) = row?;
                let p = points.entry(bucket(t, step)).or_default();
                p.0 = p.0.saturating_add(down);
                p.1 = p.1.saturating_add(up);
                p.2 = p.2.saturating_add(sessions);
                p.3 = p.3.saturating_add(gaps);
            }
        }
        let points:Vec<_>=points.into_iter().map(|(t,(down,up,sessions,gaps))|
            json!({"t":t,"down_bytes":down,"up_bytes":up,"sessions":sessions,"discontinuities":gaps})).collect();
        Ok(json!({"points":points,"step_secs":step,"recording":inner.settings.enabled}))
    }
}

type SessionHealthSummaryRow = (u64, u64, u64, u64, Option<u64>, Option<u64>);
type SessionHealthTimingRow = (u64, u64, u64, Option<u64>, Option<u64>);

/// A durable, non-authoritative health summary: never imply that missing
/// session rows mean no sessions occurred. The worker's heartbeat is separate
/// from the supervisor's opt-in settings and survives a process restart.
fn session_quality(inner: &Inner, t: u64) -> Result<Value> {
    let mut quality = json!({"recording_since":inner.recording_since,"worker_current":false,
        "observing_since":null,"last_seen":null,"dropped_sessions":0,"gap_from":null,"gap_to":null});
    if let Some(c) = &inner.connection {
        let (_, generation) = worker_settings(c)?;
        let row: Option<SessionHealthSummaryRow> = c.query_row(
            "SELECT generation,observing_since,last_seen,dropped,gap_from,gap_to FROM session_health WHERE id=1",
            [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)),
        ).optional()?;
        if let Some((observed, since, seen, dropped, from, to)) = row {
            quality["worker_current"] = json!(
                inner.settings.enabled && generation == observed && seen <= t && t - seen <= 20
            );
            quality["observing_since"] = json!(since);
            quality["last_seen"] = json!(seen);
            quality["dropped_sessions"] = json!(dropped);
            quality["gap_from"] = json!(from);
            quality["gap_to"] = json!(to);
        }
    }
    Ok(quality)
}

fn sql_count(v: u64) -> i64 {
    v.min(i64::MAX as u64) as i64
}

fn database_path() -> PathBuf {
    std::env::var_os("QELI_STATISTICS_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DB_PATH))
}

// The worker observes the existing final-counter retirement boundary. It
// retains metadata only (no counter Arcs), and never does I/O under the
// accounting lock. A bounded telemetry queue cannot stall the VPN.
#[derive(Clone)]
struct SessionRow {
    id: u64,
    started: u64,
    ended: u64,
    username: String,
    account_key: String,
    profile: String,
    down: u64,
    up: u64,
}
#[derive(Default)]
struct SessionQueue {
    generation: Option<u64>,
    observing_since: u64,
    dropped: u64,
    active: HashMap<u64, SessionRow>,
    pending: Vec<SessionRow>,
}
const SESSION_QUEUE_LIMIT: usize = 16384;
static SESSION_QUEUE: OnceLock<Mutex<SessionQueue>> = OnceLock::new();
static SESSION_RECORDING: AtomicBool = AtomicBool::new(false);
fn session_queue() -> &'static Mutex<SessionQueue> {
    SESSION_QUEUE.get_or_init(|| Mutex::new(SessionQueue::default()))
}

pub(crate) fn session_started(id: u64, username: &str, account_key: &str, profile: &str) {
    if !SESSION_RECORDING.load(Ordering::Acquire) {
        return;
    }
    if let Ok(mut q) = session_queue().lock() {
        if q.generation.is_none() {
            return;
        }
        if q.active.len() >= SESSION_QUEUE_LIMIT {
            q.dropped = q.dropped.saturating_add(1);
            return;
        }
        q.active.entry(id).or_insert_with(|| SessionRow {
            id,
            started: now(),
            ended: 0,
            username: username.into(),
            account_key: account_key.into(),
            profile: profile.into(),
            down: 0,
            up: 0,
        });
    }
}

pub(crate) fn session_finished(id: u64, down: u64, up: u64) {
    if !SESSION_RECORDING.load(Ordering::Acquire) {
        return;
    }
    if let Ok(mut q) = session_queue().lock() {
        if let Some(mut row) = q.active.remove(&id) {
            row.ended = now().max(row.started);
            row.down = down;
            row.up = up;
            if q.pending.len() < SESSION_QUEUE_LIMIT {
                q.pending.push(row);
            } else {
                q.dropped = q.dropped.saturating_add(1);
            }
        }
    }
}

/// Separate worker telemetry writer. It opens an existing database only;
/// the supervisor's opt-in settings are authoritative. Re-read inside the
/// write transaction so a completed disable cannot race a later insert.
pub(crate) fn flush_worker_sessions() -> Result<()> {
    let path = database_path();
    if !path.try_exists()? {
        update_generation(None);
        return Ok(());
    }
    anyhow::ensure!(
        std::fs::symlink_metadata(&path)?.file_type().is_file(),
        "Invalid statistics path"
    );
    let mut c = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    c.busy_timeout(Duration::from_secs(1))?;
    apply_storage_limit(&c, database_limit()?)?;
    let (settings, generation) = worker_settings(&c)?;
    let generation = settings.enabled.then_some(generation);
    update_generation(generation);
    let Some(generation) = generation else {
        return Ok(());
    };
    let (pending, dropped, observing_since) = {
        let mut q = session_queue()
            .lock()
            .map_err(|_| anyhow::anyhow!("Session telemetry unavailable"))?;
        (
            std::mem::take(&mut q.pending),
            std::mem::take(&mut q.dropped),
            q.observing_since,
        )
    };
    let result = (|| -> Result<bool> {
        check_write_space(&path, &c)?;
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let (settings, current) = worker_settings(&tx)?;
        if !settings.enabled || current != generation {
            return Ok(false);
        }
        write_sessions(&tx, &pending)?;
        write_session_health(&tx, generation, observing_since, now(), dropped)?;
        tx.commit()?;
        Ok(true)
    })();
    match result {
        Ok(true) => {
            if dropped > 0 {
                log::warn!("Statistics history missed {dropped} sessions: telemetry queue full");
            }
            Ok(())
        }
        Ok(false) => {
            // Opt-out/generation change invalidated these session records;
            // known queue losses can still be reported if recording resumes.
            if let Ok(mut q) = session_queue().lock() {
                q.dropped = q.dropped.saturating_add(dropped);
            }
            Ok(())
        }
        Err(error) => {
            if let Ok(mut q) = session_queue().lock() {
                if q.generation == Some(generation) {
                    restore_session_batch(&mut q, pending, dropped, SESSION_QUEUE_LIMIT);
                } else {
                    q.dropped = q.dropped.saturating_add(dropped);
                }
            }
            Err(error)
        }
    }
}

fn restore_session_batch(
    q: &mut SessionQueue,
    pending: Vec<SessionRow>,
    dropped: u64,
    limit: usize,
) {
    // Keep older failed rows first. Count every displaced row rather than
    // silently losing it when the live queue filled during the failed write.
    let mut all = pending;
    all.append(&mut q.pending);
    q.dropped = q
        .dropped
        .saturating_add(dropped)
        .saturating_add(all.len().saturating_sub(limit) as u64);
    all.truncate(limit);
    q.pending = all;
}

fn write_session_health(
    tx: &Transaction<'_>,
    generation: u64,
    since: u64,
    t: u64,
    dropped: u64,
) -> Result<()> {
    let previous: Option<SessionHealthTimingRow> = tx.query_row(
        "SELECT generation,observing_since,last_seen,gap_from,gap_to FROM session_health WHERE id=1", [],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)),
    ).optional()?;
    let recording_since: Option<u64> = tx
        .query_row(
            "SELECT recording_since FROM settings_meta WHERE id=1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let (from, to) = match previous {
        Some((g, s, last, _, _))
            if g != generation || s != since || t.saturating_sub(last) > 20 =>
        {
            (Some(last.min(t)), Some(t))
        }
        Some((_, _, _, from, to)) => (from, to),
        None => (
            recording_since.filter(|start| *start < since),
            recording_since
                .filter(|start| *start < since)
                .map(|_| since),
        ),
    };
    tx.execute("INSERT INTO session_health VALUES (1,?1,?2,?3,?4,?5,?6) ON CONFLICT(id) DO UPDATE SET
        generation=excluded.generation,observing_since=excluded.observing_since,last_seen=excluded.last_seen,
        dropped=MIN(9223372036854775807,dropped+excluded.dropped),gap_from=excluded.gap_from,gap_to=excluded.gap_to",
        params![generation,since,t,sql_count(dropped),from,to])?;
    Ok(())
}

fn worker_settings(c: &Connection) -> Result<(Settings, u64)> {
    let pair: Option<(String, u64)> = c
        .query_row(
            "SELECT value,generation FROM settings WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    match pair {
        Some((text, generation)) => Ok((
            serde_json::from_str::<Settings>(&text)?.validate()?,
            generation,
        )),
        None => Ok((Settings::default(), 0)),
    }
}

fn update_generation(next: Option<u64>) {
    if let Ok(mut q) = session_queue().lock() {
        if q.generation != next {
            q.generation = next;
            q.observing_since = now();
            q.active.clear();
            q.pending.clear();
        }
        SESSION_RECORDING.store(next.is_some(), Ordering::Release);
    }
}

fn write_sessions(tx: &Transaction<'_>, pending: &[SessionRow]) -> Result<()> {
    for s in pending {
        tx.execute(
            "INSERT OR IGNORE INTO sessions VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                format!("{:016x}", s.id),
                s.started,
                s.ended,
                &s.username,
                &s.account_key,
                &s.profile,
                sql_count(s.down),
                sql_count(s.up)
            ],
        )?;
    }
    Ok(())
}

// Use only existing accounting snapshots. The first observation, or a counter
// reset, is never interpreted as a full interval's worth of traffic.
fn usage_deltas(
    previous: &HashMap<String, UserUsage>,
    current: &HashMap<String, UserUsage>,
) -> Vec<(String, u64, u64, u64, u32)> {
    current
        .iter()
        .filter_map(|(name, u)| {
            let p = previous.get(name)?;
            let discontinuity =
                u.used_down < p.used_down || u.used_up < p.used_up || u.sessions < p.sessions;
            let (down, up, sessions) = if discontinuity {
                (0, 0, 0)
            } else {
                (
                    u.used_down - p.used_down,
                    u.used_up - p.used_up,
                    u.sessions - p.sessions,
                )
            };
            (discontinuity || down > 0 || up > 0 || sessions > 0)
                .then(|| (name.clone(), down, up, sessions, u32::from(discontinuity)))
        })
        .collect()
}

fn write_point(tx: &Transaction<'_>, p: &Point) -> Result<()> {
    let vals = [
        ("up_mbps", p.tunnel_available.then_some(p.up_mbps)),
        ("down_mbps", p.tunnel_available.then_some(p.down_mbps)),
        ("clients", p.tunnel_available.then_some(p.clients as f64)),
        ("cpu_pct", p.cpu_available.then_some(p.cpu_pct)),
        ("mem_pct", p.mem_available.then_some(p.mem_pct)),
        ("wan_rx_mbps", p.wan_rx_mbps),
        ("wan_tx_mbps", p.wan_tx_mbps),
        ("disk_pct", p.disk_pct),
        ("rss_bytes", p.rss_bytes.map(|v| v as f64)),
    ];
    for (metric, value) in vals {
        let Some(value) = value.filter(|v| v.is_finite() && *v >= 0.) else {
            continue;
        };
        // Only a newly recorded second contributes to the rollups.
        if tx.execute(
            "INSERT OR IGNORE INTO host VALUES (1,?1,?2,?3,1,?3)",
            params![p.t, metric, value],
        )? == 0
        {
            continue;
        }
        for step in [60, 300] {
            tx.execute(
                "INSERT INTO host VALUES (?1,?2,?3,?4,1,?4)
              ON CONFLICT(resolution,t,metric) DO UPDATE SET total=total+excluded.total,
              samples=samples+1,peak=MAX(peak,excluded.peak)",
                params![step, bucket(p.t, step), metric, value],
            )?;
        }
    }
    Ok(())
}

fn prune_history(tx: &Transaction<'_>, s: Settings, t: u64) -> Result<()> {
    for (step, window) in [
        (1, u64::from(s.raw_hours) * 3600),
        (60, u64::from(s.minute_days) * DAY),
        (300, u64::from(s.five_minute_days) * DAY),
    ] {
        tx.execute(
            "DELETE FROM host WHERE resolution=?1 AND t<?2",
            params![step, cutoff(t, window, step)],
        )?;
    }
    for (step, window) in [
        (300, u64::from(s.user_five_minute_days) * DAY),
        (DAY, u64::from(s.user_daily_days) * DAY),
    ] {
        tx.execute(
            "DELETE FROM users WHERE resolution=?1 AND t<?2",
            params![step, cutoff(t, window, step)],
        )?;
    }
    tx.execute(
        "DELETE FROM sessions WHERE ended<?1",
        [t.saturating_sub(u64::from(s.session_days) * DAY)],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_counter_conversions_remain_checked() {
        let c = Connection::open_in_memory().unwrap();
        let maximum = i64::MAX as u64;
        let stored: u64 = c.query_row("SELECT ?1", [maximum], |r| r.get(0)).unwrap();
        assert_eq!(stored, maximum);
        assert!(c
            .query_row("SELECT -1", [], |r| r.get::<_, u64>(0))
            .is_err());
        c.execute("CREATE TABLE counters(value INTEGER NOT NULL)", [])
            .unwrap();
        assert!(c
            .execute("INSERT INTO counters VALUES(?1)", [u64::MAX])
            .is_err());
    }

    fn point(t: u64, cpu: f64) -> Point {
        Point {
            t,
            up_mbps: 2.,
            down_mbps: 3.,
            cpu_pct: cpu,
            mem_pct: 20.,
            clients: 1,
            wan_rx_mbps: None,
            wan_tx_mbps: None,
            disk_pct: Some(50.),
            rss_bytes: None,
            tunnel_available: true,
            cpu_available: true,
            mem_available: true,
        }
    }

    #[test]
    fn opted_out_and_rollups_persist_and_keep_peaks() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-statistics-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("statistics.sqlite3");
        let stats = Statistics::default();
        stats.configure_path(path.clone()).unwrap();
        assert!(!stats.enabled());
        assert!(!path.exists());
        stats
            .save(
                Settings {
                    enabled: true,
                    ..Settings::default()
                },
                0,
            )
            .unwrap();
        let t = bucket(now(), 300) + 300;
        stats
            .record(&[point(t, 20.), point(t + 1, 80.)], None, t + 1)
            .unwrap();
        stats
            .record(&[point(t, 20.), point(t + 1, 80.)], None, t + 1)
            .unwrap();
        let history = stats.history(21600, t + 1).unwrap();
        assert_eq!(history["points"][0]["cpu_pct"], 50.);
        assert_eq!(history["points"][0]["peak_cpu_pct"], 80.);
        stats.save(Settings::default(), 1).unwrap();
        let stale = stats
            .save(
                Settings {
                    enabled: true,
                    ..Settings::default()
                },
                1,
            )
            .unwrap();
        assert_eq!(stale["kind"], "statistics_revision_conflict");
        assert!(!stats.enabled());
        stats.record(&[point(t + 2, 100.)], None, t + 2).unwrap();
        drop(stats);
        let reopened = Statistics::default();
        reopened.configure_path(path).unwrap();
        assert!(!reopened.enabled());
        assert_eq!(reopened.status().unwrap()["revision"], 2);
        assert_eq!(
            reopened.history(21600, t + 2).unwrap()["points"][0]["peak_cpu_pct"],
            80.
        );
        drop(reopened);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn precise_low_rates_survive_sqlite_mean_and_peak() {
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        let t = 100 * DAY;
        let tx = c.transaction().unwrap();
        for (i, rate) in [0.01, 0.03].into_iter().enumerate() {
            let mut p = point(t + i as u64, 10.);
            p.up_mbps = rate;
            p.down_mbps = rate;
            p.wan_rx_mbps = Some(rate);
            p.wan_tx_mbps = Some(rate);
            write_point(&tx, &p).unwrap();
        }
        tx.commit().unwrap();
        let history = Statistics::default();
        history.inner.lock().unwrap().connection = Some(c);
        let result = history.history(900, t + 2).unwrap();
        for metric in ["up_mbps", "down_mbps", "wan_rx_mbps", "wan_tx_mbps"] {
            assert!((result["points"][0][metric].as_f64().unwrap() - 0.02).abs() < 1e-10);
            assert_eq!(result["points"][0][format!("peak_{metric}")], 0.03);
        }
    }

    #[test]
    fn failed_session_write_counts_displaced_records_and_persists_health() {
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        let row = |id| SessionRow {
            id,
            started: 100,
            ended: 101,
            username: "u".into(),
            account_key: "u".into(),
            profile: "udp".into(),
            down: 1,
            up: 2,
        };
        let mut q = SessionQueue {
            generation: Some(1),
            observing_since: 100,
            pending: vec![row(3), row(4)],
            dropped: 2,
            ..Default::default()
        };
        restore_session_batch(&mut q, vec![row(1), row(2)], 1, 3);
        assert_eq!(
            q.pending.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(q.dropped, 4);
        let enabled = Settings {
            enabled: true,
            ..Default::default()
        };
        c.execute(
            "INSERT INTO settings VALUES (1,?1,1)",
            params![serde_json::to_string(&enabled).unwrap()],
        )
        .unwrap();
        c.execute("INSERT INTO settings_meta VALUES (1,1,95)", [])
            .unwrap();
        let tx = c.transaction().unwrap();
        write_session_health(&tx, 1, 100, 105, q.dropped).unwrap();
        tx.commit().unwrap();
        let tx = c.transaction().unwrap();
        write_session_health(&tx, 1, 100, 140, 1).unwrap();
        tx.commit().unwrap();
        let stats = Statistics::default();
        let mut inner = stats.inner.lock().unwrap();
        inner.settings = enabled;
        inner.connection = Some(c);
        let health = session_quality(&inner, 141).unwrap();
        assert_eq!(health["dropped_sessions"], 5);
        assert_eq!(health["gap_from"], 105);
        assert_eq!(health["gap_to"], 140);
        assert_eq!(health["worker_current"], true);
        assert_eq!(
            session_quality(&inner, 161).unwrap()["worker_current"],
            false
        );
        inner
            .connection
            .as_ref()
            .unwrap()
            .execute("UPDATE settings SET generation=2", [])
            .unwrap();
        assert_eq!(
            session_quality(&inner, 141).unwrap()["worker_current"],
            false
        );
    }

    #[test]
    fn failed_session_batch_counts_every_entry_that_cannot_be_restored() {
        let row = SessionRow {
            id: 1,
            started: 1,
            ended: 2,
            username: "alice".into(),
            account_key: "alice".into(),
            profile: "main".into(),
            down: 0,
            up: 0,
        };
        let mut queue = SessionQueue::default();
        queue.pending.resize(SESSION_QUEUE_LIMIT - 1, row.clone());
        restore_session_batch(&mut queue, vec![row.clone(), row], 0, SESSION_QUEUE_LIMIT);
        assert_eq!(queue.dropped, 1);
        assert_eq!(queue.pending.len(), SESSION_QUEUE_LIMIT);
    }

    #[tokio::test]
    async fn headless_sampler_starts_after_delayed_statistics_enablement() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-statistics-delayed-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let metrics = std::sync::Arc::new(super::super::metrics::MetricsState::new());
        metrics
            .statistics
            .configure_path(dir.join("stats.sqlite3"))
            .unwrap();
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(super::super::metrics::run_sampler(
            metrics.clone(),
            Vec::new(),
            false,
            dir.join("control.sock").to_string_lossy().into_owned(),
            shutdown,
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(metrics.history_json().await["points"]
            .as_array()
            .unwrap()
            .is_empty());
        metrics
            .statistics
            .save(
                Settings {
                    enabled: true,
                    ..Settings::default()
                },
                0,
            )
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while metrics.history_json().await["points"]
                .as_array()
                .unwrap()
                .is_empty()
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        stop.send(true).unwrap();
        task.await.unwrap();
        drop(metrics);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn database_page_limit_rejects_growth_and_allows_expired_rows_to_be_removed() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        let page_size: u64 = c.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
        let pages: u64 = c.query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap();
        apply_storage_limit(&c, (pages + 2) * page_size).unwrap();
        let error = c
            .execute(
                "INSERT INTO sessions VALUES ('id',1,2,?1,'key','p',1,1)",
                ["x".repeat((page_size * 8) as usize)],
            )
            .unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DiskFull)
        );
        assert_eq!(c.execute("DELETE FROM sessions", []).unwrap(), 0);
    }

    #[test]
    fn counter_reset_does_not_invent_new_usage() {
        let old = HashMap::from([(
            "alice".into(),
            UserUsage {
                used_down: 30,
                used_up: 40,
                sessions: 2,
                ..Default::default()
            },
        )]);
        let new = HashMap::from([(
            "alice".into(),
            UserUsage {
                used_down: 10,
                used_up: 50,
                sessions: 2,
                ..Default::default()
            },
        )]);
        assert_eq!(usage_deltas(&old, &new), vec![("alice".into(), 0, 0, 0, 1)]);
        assert!(usage_deltas(&HashMap::new(), &new).is_empty());
        assert!(Settings {
            raw_hours: 0,
            ..Settings::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn user_traffic_rollups_are_scoped_to_account_and_keep_gaps() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        let t = 100 * DAY;
        for (resolution, time, account, down, up, sessions, gaps) in [
            (300, t, "a", 100, 5, 1, 0),
            (300, t + 300, "a", 200, 7, 0, 1),
            (300, t + 300, "b", 999, 999, 1, 0),
            (DAY, t, "a", 300, 12, 1, 1),
        ] {
            c.execute(
                "INSERT INTO users VALUES (?1,?2,?3,'alice',?4,?5,?6,?7)",
                params![resolution, time, account, down, up, sessions, gaps],
            )
            .unwrap();
        }
        let history = Statistics::default();
        history.inner.lock().unwrap().connection = Some(c);
        let short = history.user_traffic_history("a", t, t + 3600).unwrap();
        assert_eq!(short["step_secs"], 3600);
        assert_eq!(short["points"][0]["down_bytes"], 300);
        assert_eq!(short["points"][0]["up_bytes"], 12);
        assert_eq!(short["points"][0]["discontinuities"], 1);
        assert_eq!(short["points"].as_array().unwrap().len(), 1);
        let long = history.user_traffic_history("a", t - DAY, t + DAY).unwrap();
        assert_eq!(long["step_secs"], DAY);
        assert_eq!(long["points"][0]["down_bytes"], 300);
        assert!(history
            .user_traffic_history("new-account", t, t + 3600)
            .unwrap()["points"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(history.user_traffic_history("a", t, t + 731 * DAY).is_err());
    }

    #[test]
    fn completed_sessions_are_independent_idempotent_and_expire() {
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        let t = 100 * DAY;
        let records = [
            SessionRow {
                id: 1,
                started: t - 100,
                ended: t - 95,
                username: "alice".into(),
                account_key: "alice-1".into(),
                profile: "udp".into(),
                down: 100,
                up: 9,
            },
            SessionRow {
                id: 2,
                started: t - 10,
                ended: t - 5,
                username: "alice".into(),
                account_key: "alice-1".into(),
                profile: "tcp".into(),
                down: 250,
                up: 17,
            },
            SessionRow {
                id: 3,
                started: t - 40 * DAY,
                ended: t - 39 * DAY,
                username: "alice".into(),
                account_key: "alice-1".into(),
                profile: "udp".into(),
                down: 5,
                up: 1,
            },
        ];
        let tx = c.transaction().unwrap();
        write_sessions(&tx, &records).unwrap();
        write_sessions(&tx, &records).unwrap();
        prune_history(&tx, Settings::default(), t).unwrap();
        tx.commit().unwrap();
        let rows = c
            .query_row(
                "SELECT COUNT(*),SUM(down),SUM(up) FROM sessions WHERE username='alice'",
                [],
                |r| {
                    Ok((
                        r.get::<_, u64>(0)?,
                        r.get::<_, u64>(1)?,
                        r.get::<_, u64>(2)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(rows, (2, 350, 26));
        let history = Statistics::default();
        history.inner.lock().unwrap().connection = Some(c);
        assert!(
            history.session_history("alice-2", 0, t, 50, 0).unwrap()["sessions"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let first = history.session_history("alice-1", 0, t, 1, 0).unwrap();
        assert_eq!(first["sessions"][0]["down_bytes"], 250);
        assert_eq!(first["has_more"], true);
    }
}
