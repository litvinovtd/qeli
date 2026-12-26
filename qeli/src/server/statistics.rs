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

pub(crate) mod backup;
pub(crate) mod user_overview;

const DB_PATH: &str = "/var/lib/qeli/statistics.sqlite3";
const DAY: u64 = 86400;
// Quarter-hour UTC observations permit regrouping into any supported UTC offset
// while keeping the legacy UTC daily archive compact and independently readable.
const CALENDAR_DETAIL: u64 = 900;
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

fn check_free_space(path: &Path, additional: u64) -> Result<()> {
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
        available >= u128::from(RESERVE_BYTES) + u128::from(additional),
        "Statistics storage needs 64 MiB free in addition to the requested data"
    );
    Ok(())
}

fn check_write_space(path: &Path, c: &Connection) -> Result<()> {
    check_free_space(path, 0)?;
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

const CAPACITY_DELETE_BATCH: u64 = 512;
const CAPACITY_DELETE_PASSES: usize = 8;

fn is_database_full(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<rusqlite::Error>()
        .is_some_and(|e| e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull))
}

fn capacity_status(c: Option<&Connection>) -> Result<Value> {
    let data = match c {
        Some(c) => c
            .query_row(
                "SELECT last_at,deleted FROM capacity_eviction WHERE id=1",
                [],
                |row| Ok((row.get::<_, u64>(0)?, row.get::<_, u64>(1)?)),
            )
            .optional()?,
        None => None,
    };
    Ok(json!({"last_eviction":data.map(|v|v.0),"deleted_rows":data.map_or(0, |v|v.1)}))
}

/// Free a bounded number of oldest history rows, across all stored
/// resolutions and completed sessions. Never touch settings, credentials,
/// usage counters or quotas. Reuse SQLite free pages; the file need not shrink.
/// Commit this separately from a later write so FULL cannot undo reclamation.
fn reclaim_capacity(tx: &Transaction<'_>, limit: u64, now: u64, force: bool) -> Result<usize> {
    let page_size: u64 = tx.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    let cap = limit / page_size;
    let reserve = (cap / 32).clamp(16, 512);
    let room = |c: &Connection| -> Result<u64> {
        let pages: u64 = c.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let free: u64 = c.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
        Ok(cap.saturating_sub(pages).saturating_add(free))
    };
    let mut deleted = 0usize;
    for pass in 0..CAPACITY_DELETE_PASSES {
        if room(tx)? >= reserve && !(force && pass == 0) {
            break;
        }
        let mut candidates = Vec::with_capacity(7);
        for (table, resolution) in [
            ("host", 1),
            ("host", 60),
            ("host", 300),
            ("users", 300),
            ("users", CALENDAR_DETAIL),
            ("users", DAY),
            ("sessions", 0),
        ] {
            let t: Option<u64> = match table {
                "host" => tx.query_row(
                    "SELECT MIN(t) FROM host WHERE resolution=?1",
                    [resolution],
                    |r| r.get(0),
                )?,
                "users" => tx.query_row(
                    "SELECT MIN(t) FROM users WHERE resolution=?1",
                    [resolution],
                    |r| r.get(0),
                )?,
                _ => tx.query_row("SELECT MIN(ended) FROM sessions", [], |r| r.get(0))?,
            };
            if let Some(t) = t {
                // Rollups represent a whole interval; preserve a current
                // daily/minute bucket over a raw observation that ended earlier.
                candidates.push((
                    t.saturating_add(resolution.saturating_sub(1)),
                    table,
                    resolution,
                ));
            }
        }
        candidates.sort_unstable();
        let Some(&(_, table, resolution)) = candidates.first() else {
            break;
        };
        // Never skip past an older history source when reclaiming a chunk.
        // Choose the next-oldest source's timestamp as an inclusive boundary.
        let next = candidates
            .get(1)
            .map_or(i64::MAX as u64, |v| v.0)
            .saturating_sub(resolution.saturating_sub(1));
        let changed = match table {
            "host" => tx.execute("DELETE FROM host WHERE (resolution,t,metric) IN
                (SELECT resolution,t,metric FROM host WHERE resolution=?1 AND t<=?2 ORDER BY t,metric LIMIT ?3)",params![resolution,next,CAPACITY_DELETE_BATCH])?,
            "users" => tx.execute("DELETE FROM users WHERE (resolution,t,account_key) IN
                (SELECT resolution,t,account_key FROM users WHERE resolution=?1 AND t<=?2 ORDER BY t,account_key LIMIT ?3)",params![resolution,next,CAPACITY_DELETE_BATCH])?,
            _ => tx.execute("DELETE FROM sessions WHERE (session_id,started,profile,account_key) IN
                (SELECT session_id,started,profile,account_key FROM sessions WHERE ended<=?1 ORDER BY ended LIMIT ?2)",params![next,CAPACITY_DELETE_BATCH])?,
        };
        if changed == 0 {
            break;
        }
        deleted += changed;
    }
    if deleted > 0 {
        tx.execute("INSERT INTO capacity_eviction VALUES(1,?1,?2) ON CONFLICT(id) DO UPDATE SET last_at=excluded.last_at,deleted=MIN(9223372036854775807,deleted+excluded.deleted)",
            params![now,deleted as u64])?;
    }
    Ok(deleted)
}

fn storage_status(path: Option<&Path>, settings: Settings) -> Value {
    let size = |suffix: &str| -> u64 {
        path.and_then(|path| {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            std::fs::metadata(PathBuf::from(name)).ok()
        })
        .map_or(0, |meta| meta.len())
    };
    json!({
        "default_max_mib":database_limit().ok().map(|bytes| bytes / MIB),
        "max_mib":settings.storage_limit().ok().map(|bytes| bytes / MIB),
        "database_bytes":size(""),
        "wal_bytes":size("-wal")
    })
}
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS settings_meta (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, recording_since INTEGER);
CREATE TABLE IF NOT EXISTS capacity_eviction (id INTEGER PRIMARY KEY CHECK(id=1), last_at INTEGER NOT NULL, deleted INTEGER NOT NULL);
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
    /// None uses the administrator's environment default (256 MiB otherwise).
    #[serde(default)]
    pub max_mib: Option<u32>,
    #[serde(default)]
    pub report_utc_offset_minutes: i16,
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
            max_mib: None,
            report_utc_offset_minutes: 0,
        }
    }
}

impl Settings {
    fn storage_limit(self) -> Result<u64> {
        match self.max_mib {
            Some(mib) => {
                anyhow::ensure!(
                    (16..=4096).contains(&mib),
                    "Statistics size limit must be 16–4096 MiB"
                );
                Ok(u64::from(mib) * MIB)
            }
            None => database_limit(),
        }
    }

    fn validate(self) -> Result<Self> {
        self.storage_limit()?;
        user_overview::validate_report_offset(self.report_utc_offset_minutes)?;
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
    let default_limit = database_limit()?;
    // A previous version may already have reached its configured page cap.
    // Permit only a small, one-time schema overhead for the eviction metadata;
    // configure_path reinstates the persisted limit before recording.
    let missing_capacity_table: bool = c.query_row("SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='capacity_eviction' AND type='table')",[],|row|row.get(0))?;
    let schema_limit = if version == 1 && missing_capacity_table {
        let pages: u64 = c.query_row("PRAGMA page_count", [], |row| row.get(0))?;
        let page_size: u64 = c.query_row("PRAGMA page_size", [], |row| row.get(0))?;
        default_limit.max(pages.saturating_add(8).saturating_mul(page_size))
    } else {
        default_limit
    };
    apply_storage_limit(&c, schema_limit)?;
    c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")?;
    c.execute_batch(SCHEMA)?;
    c.pragma_update(None, "user_version", 1)?;
    apply_storage_limit(&c, default_limit)?;
    Ok(c)
}

#[derive(Default)]
pub(crate) struct SessionFilter<'a> {
    pub profile: Option<&'a str>,
    pub duration: Option<&'a str>,
    pub sort: Option<&'a str>,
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
    baseline_at: Option<u64>,
    error: Option<String>,
}

/// Enabled is a cheap sampler-side load. All SQLite calls are made on
/// blocking tasks, serialised by the mutex; never from an async reactor or
/// a data-plane worker.
pub(crate) struct Statistics {
    enabled: AtomicBool,
    inner: Mutex<Inner>,
    reports: user_overview::snapshot::Cache,
}

impl Default for Statistics {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            reports: Default::default(),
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
                baseline_at: None,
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
            apply_storage_limit(&c, settings.storage_limit()?)?;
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
            "backup_statistics_supported":true,
            "storage":storage_status(inner.path.as_deref(), inner.settings),
            "capacity_eviction":capacity_status(inner.connection.as_ref())?,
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
                    json!({"ok":true,"settings":settings,"revision":inner.revision,"database_exists":false,"storage":storage_status(Some(&path),settings)}),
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
        let previous_limit = inner.settings.storage_limit()?;
        let next_limit = settings.storage_limit()?;
        let c = inner
            .connection
            .as_mut()
            .context("Statistics database unavailable")?;
        if settings.enabled {
            check_write_space(&path, c)?;
        }
        // Raise the limit before saving to permit recovery from SQLITE_FULL.
        // Lower it after committing the configuration (never delete history).
        apply_storage_limit(c, previous_limit.max(next_limit))?;
        let saved = (|| -> Result<()> {
            let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute("INSERT INTO settings (id,value,generation) VALUES (1,?1,1) ON CONFLICT(id) DO UPDATE SET
            value=excluded.value,generation=generation+?2",
            params![serde_json::to_string(&settings)?,u32::from(toggled)])?;
            tx.execute("INSERT INTO settings_meta VALUES (1,?1,?2) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,recording_since=excluded.recording_since",
            params![revision,recording_since])?;
            tx.commit()?;
            Ok(())
        })();
        if let Err(error) = saved {
            let _ = apply_storage_limit(c, previous_limit);
            return Err(error);
        }
        let limit_error = apply_storage_limit(c, next_limit).err();
        if toggled {
            inner.enabled_at = now();
            inner.last_written = None;
            inner.baseline.clear();
            inner.baseline_at = None;
        }
        inner.settings = settings;
        inner.revision = revision;
        inner.recording_since = recording_since;
        inner.error = limit_error.map(|e| e.to_string());
        // Prune according to changed retention on the next enabled batch.
        inner.last_pruned = 0;
        self.enabled.store(settings.enabled, Ordering::Release);
        Ok(
            json!({"ok":true,"settings":settings,"revision":revision,"database_exists":true,
            "error":inner.error,"storage":storage_status(Some(&path),settings)}),
        )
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
            .map(|snapshot| usage_deltas(&inner.baseline, snapshot, inner.baseline_at, t));
        let path = inner.path.clone().context("Statistics path unavailable")?;
        let c = inner
            .connection
            .as_mut()
            .context("Statistics database unavailable")?;
        let mut pruned = false;
        let result = (|| -> Result<()> {
            // Retry applying the current cap if applying it during save failed.
            apply_storage_limit(c, settings.storage_limit()?)?;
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
            for attempt in 0..2 {
                let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                reclaim_capacity(&tx, settings.storage_limit()?, t, attempt > 0)?;
                tx.commit()?;
                latest = previous;
                let write = (|| -> Result<()> {
                    let tx = c.transaction()?;
                    for p in points.iter().filter(|p| {
                        p.t >= start && p.t <= t && previous.is_none_or(|last| p.t > last)
                    }) {
                        write_point(&tx, p)?;
                        latest = Some(latest.map_or(p.t, |last| last.max(p.t)));
                    }
                    if let Some(deltas) = &user_deltas {
                        for (account, delta) in deltas {
                            let user = account
                                .strip_prefix('\0')
                                .and_then(|v| v.rsplit_once(':'))
                                .map(|(name, _)| name)
                                .unwrap_or(account);
                            write_user_observation(&tx, t, account, user, delta)?;
                        }
                    }
                    tx.commit()?;
                    Ok(())
                })();
                match write {
                    Err(ref error) if attempt == 0 && is_database_full(error) => continue,
                    other => return other,
                }
            }
            unreachable!()
        })();
        if pruned {
            inner.last_pruned = t;
        }
        match result {
            Ok(()) => {
                inner.last_written = latest;
                if let Some(users) = users {
                    inner.baseline = users;
                    inner.baseline_at = Some(t);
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
        filter: SessionFilter<'_>,
    ) -> Result<Value> {
        anyhow::ensure!(
            (1..=100).contains(&limit) && offset <= 100_000 && since <= until,
            "Invalid session history range"
        );
        // Only constant fragments are interpolated. The account and profile
        // are always bound parameters, including for historical profiles.
        let duration = match filter.duration.unwrap_or("all") {
            "all" => "",
            "short" => " AND ended-started<60",
            "medium" => " AND ended-started>=60 AND ended-started<600",
            "long" => " AND ended-started>=600",
            _ => anyhow::bail!("Invalid session duration"),
        };
        let order = match filter.sort.unwrap_or("newest") {
            "newest" => "ended DESC",
            "oldest" => "ended ASC",
            "duration" => "ended-started DESC,ended DESC",
            "traffic" => "down+up DESC,ended DESC",
            _ => anyhow::bail!("Invalid session sort"),
        };
        let profile = filter.profile.filter(|p| !p.is_empty());
        let inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        let mut result = json!({
            "ok":true, "sessions":[], "profiles":[], "has_more":false,
            "matching_count":0, "duration_secs":0, "recording":inner.settings.enabled,
            "capacity_eviction":capacity_status(inner.connection.as_ref())?,
            "session_quality":session_quality(&inner, now())?
        });
        if inner.connection.is_none() {
            return Ok(result);
        }
        // Keep the sampler free during long scans. In-memory test fixtures
        // have no path and must use the existing connection.
        let reader = inner
            .path
            .as_deref()
            .map(user_overview::open_report_reader)
            .transpose()?;
        let held = if reader.is_some() {
            drop(inner);
            None
        } else {
            Some(inner)
        };
        let c = reader
            .as_ref()
            .or_else(|| held.as_ref()?.connection.as_ref())
            .context("Statistics database unavailable")?;
        let tx = c.unchecked_transaction()?;
        let range = "FROM sessions WHERE account_key=?1 AND ended>=?2 AND ended<=?3";
        let scoped = format!("{range} AND (?4 IS NULL OR profile=?4){duration}");
        let mut names = tx.prepare(&format!("SELECT DISTINCT profile {range} ORDER BY profile"))?;
        let profiles = names
            .query_map(params![account_key, since, until], |r| {
                r.get::<_, String>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let (count, seconds): (u64, u64) = tx.query_row(
            &format!("SELECT COUNT(*),COALESCE(SUM(MAX(ended-started,0)),0) {scoped}"),
            params![account_key, since, until, profile],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let mut page = tx.prepare(&format!(
            "SELECT session_id,profile,started,ended,down,up {scoped}
             ORDER BY {order},session_id DESC,started DESC,profile DESC LIMIT ?5 OFFSET ?6"
        ))?;
        let rows = page
            .query_map(
                params![account_key, since, until, profile, limit, offset],
                |r| {
                    Ok(json!({
                        "session_id":r.get::<_,String>(0)?,"profile":r.get::<_,String>(1)?,
                        "started":r.get::<_,u64>(2)?,"ended":r.get::<_,u64>(3)?,
                        "down_bytes":r.get::<_,u64>(4)?,"up_bytes":r.get::<_,u64>(5)?
                    }))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        result["has_more"] = json!(u64::from(offset + limit) < count);
        result["matching_count"] = json!(count);
        result["duration_secs"] = json!(seconds);
        result["profiles"] = json!(profiles);
        result["sessions"] = Value::Array(rows);
        Ok(result)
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
        for attempt in 0..2 {
            let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let (settings, current) = worker_settings(&tx)?;
            if !settings.enabled || current != generation {
                return Ok(false);
            }
            // Re-read and apply the cap under the writer lock: a concurrent
            // settings save must not allow a worker to use the previous limit.
            apply_storage_limit(&tx, settings.storage_limit()?)?;
            reclaim_capacity(&tx, settings.storage_limit()?, now(), attempt > 0)?;
            tx.commit()?;
            let write = (|| -> Result<bool> {
                let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let (settings, current) = worker_settings(&tx)?;
                if !settings.enabled || current != generation {
                    return Ok(false);
                }
                apply_storage_limit(&tx, settings.storage_limit()?)?;
                write_sessions(&tx, &pending)?;
                write_session_health(&tx, generation, observing_since, now(), dropped)?;
                tx.commit()?;
                Ok(true)
            })();
            match write {
                Err(ref error) if attempt == 0 && is_database_full(error) => continue,
                other => return other,
            }
        }
        unreachable!()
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UsageDelta {
    down: u64,
    up: u64,
    sessions: u64,
    gap: u32,
}

// The initial snapshot is a baseline even when empty. Only a counter
// created since the previous successful snapshot has a known zero origin.
// Counter resets and legacy/imported totals must not become new traffic.
fn usage_deltas(
    previous: &HashMap<String, UserUsage>,
    current: &HashMap<String, UserUsage>,
    baseline_at: Option<u64>,
    sampled_at: u64,
) -> Vec<(String, UsageDelta)> {
    let zero = UserUsage::default();
    current
        .iter()
        .filter_map(|(name, u)| {
            let p = previous.get(name).or_else(|| {
                let born = u64::try_from(u.counter_started?).ok()?;
                (baseline_at?..=sampled_at).contains(&born).then_some(&zero)
            })?;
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
            (discontinuity || down > 0 || up > 0 || sessions > 0).then(|| {
                (
                    name.clone(),
                    UsageDelta {
                        down,
                        up,
                        sessions,
                        gap: u32::from(discontinuity),
                    },
                )
            })
        })
        .collect()
}

fn write_user_observation(
    tx: &Transaction<'_>,
    t: u64,
    account: &str,
    user: &str,
    delta: &UsageDelta,
) -> Result<()> {
    let UsageDelta {
        down,
        up,
        sessions,
        gap,
    } = *delta;
    // Bootstrap the current quarter-hour from any existing five-minute
    // observations (including a partial interval during upgrade), once.
    let detail_t = bucket(t, CALENDAR_DETAIL);
    tx.execute(
        "INSERT OR IGNORE INTO users
        SELECT ?1,?2,account_key,username,CAST(TOTAL(down) AS INTEGER),CAST(TOTAL(up) AS INTEGER),
        CAST(TOTAL(sessions) AS INTEGER),CAST(TOTAL(discontinuities) AS INTEGER)
        FROM users WHERE resolution=300 AND account_key=?3 AND t>=?2 AND t<?4
        AND NOT EXISTS(SELECT 1 FROM users d WHERE d.resolution=?1 AND d.t=?2 AND d.account_key=?3)
        GROUP BY account_key",
        params![
            CALENDAR_DETAIL,
            detail_t,
            account,
            detail_t + CALENDAR_DETAIL
        ],
    )?;
    for step in [300, CALENDAR_DETAIL, DAY] {
        tx.execute("INSERT INTO users VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
          ON CONFLICT(resolution,t,account_key) DO UPDATE SET down=down+excluded.down,up=up+excluded.up,
          sessions=sessions+excluded.sessions,discontinuities=discontinuities+excluded.discontinuities",
          params![step,bucket(t,step),account,user,sql_count(down),sql_count(up),sql_count(sessions),gap])?;
    }
    Ok(())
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
        (CALENDAR_DETAIL, u64::from(s.user_daily_days) * DAY),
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
    fn session_page_filters_the_whole_account_before_pagination() {
        let stats = Statistics::default();
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        db.execute_batch(
            "WITH RECURSIVE seq(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i<5100)
             INSERT INTO sessions SELECT printf('%04d',i),1000,1059,'a','key','main',i,1 FROM seq;
             INSERT INTO sessions VALUES
             ('a',1000,1060,'a','key','extra',10000,1),
             ('b',1000,1599,'a','key','extra',2,3),
             ('c',1000,1600,'a','key','extra',1,1),
             ('d',1000,1601,'a','key','late',1,1),
             ('e',1000,1600,'a','deleted','old',1,1);",
        )
        .unwrap();
        stats.inner.lock().unwrap().connection = Some(db);
        let read = |profile: Option<&str>, duration: &str, sort: &str, offset| {
            stats.session_history(
                "key",
                1059,
                1600,
                50,
                offset,
                SessionFilter {
                    profile,
                    duration: Some(duration),
                    sort: Some(sort),
                },
            )
        };
        let page = read(None, "short", "newest", 5050).unwrap();
        assert_eq!(page["profiles"], json!(["extra", "main"]));
        assert_eq!(page["matching_count"], 5100);
        assert_eq!(page["duration_secs"], 5100 * 59);
        assert_eq!(page["sessions"][0]["session_id"], "0050");
        assert_eq!(page["has_more"], false);
        assert_eq!(
            read(None, "short", "oldest", 5000).unwrap()["has_more"],
            true
        );
        let extra = read(Some("extra"), "medium", "duration", 0).unwrap();
        assert_eq!(extra["matching_count"], 2);
        assert_eq!(extra["duration_secs"], 659);
        assert_eq!(extra["sessions"][0]["session_id"], "b");
        assert_eq!(
            read(None, "long", "newest", 0).unwrap()["matching_count"],
            1
        );
        assert_eq!(
            read(None, "all", "traffic", 0).unwrap()["sessions"][0]["session_id"],
            "a"
        );
        assert_eq!(
            read(Some("missing"), "all", "newest", 0).unwrap()["matching_count"],
            0
        );
        assert!(read(None, "bad", "newest", 0).is_err());
        assert!(read(None, "all", "bad", 0).is_err());
    }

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
    fn storage_limit_is_revisioned_persisted_and_backward_compatible() {
        let legacy = serde_json::json!({"enabled":false,"raw_hours":1,"minute_days":30,
            "five_minute_days":365,"user_five_minute_days":30,"user_daily_days":365,"session_days":30});
        let old: Settings = serde_json::from_value(legacy).unwrap();
        assert_eq!(old.max_mib, None);
        assert!(Settings {
            max_mib: Some(15),
            ..old
        }
        .validate()
        .is_err());
        assert!(Settings {
            max_mib: Some(4097),
            ..old
        }
        .validate()
        .is_err());
        let dir = std::env::temp_dir().join(format!(
            "qeli-statistics-limit-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let path = dir.join("stats.sqlite3");
        let stats = Statistics::default();
        stats.configure_path(path.clone()).unwrap();
        assert!(!path.exists());
        stats
            .save(
                Settings {
                    max_mib: Some(16),
                    ..old
                },
                0,
            )
            .unwrap();
        assert_eq!(stats.status().unwrap()["storage"]["max_mib"], 16);
        assert_eq!(
            stats
                .save(
                    Settings {
                        max_mib: Some(32),
                        ..old
                    },
                    0
                )
                .unwrap()["kind"],
            "statistics_revision_conflict"
        );
        stats
            .save(
                Settings {
                    max_mib: Some(32),
                    ..old
                },
                1,
            )
            .unwrap();
        drop(stats);
        let reopened = Statistics::default();
        reopened.configure_path(path).unwrap();
        assert_eq!(reopened.status().unwrap()["settings"]["max_mib"], 32);
        let inner = reopened.inner.lock().unwrap();
        let c = inner.connection.as_ref().unwrap();
        let pages: u64 = c
            .query_row("PRAGMA max_page_count", [], |r| r.get(0))
            .unwrap();
        let size: u64 = c.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
        assert_eq!(pages * size, 32 * MIB);
        drop(inner);
        drop(reopened);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn existing_version_one_history_gets_capacity_metadata_without_losing_rows() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-statistics-migrate-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let path = dir.join("stats.sqlite3");
        let c = open(&path).unwrap();
        c.execute("DROP TABLE capacity_eviction", []).unwrap();
        c.execute(
            "INSERT INTO sessions VALUES('1',1,2,'alice','alice','p',3,4)",
            [],
        )
        .unwrap();
        drop(c);
        let stats = Statistics::default();
        stats.configure_path(path).unwrap();
        assert_eq!(
            stats.status().unwrap()["capacity_eviction"]["deleted_rows"],
            0
        );
        assert_eq!(
            stats
                .session_history("alice", 0, 10, 50, 0, SessionFilter::default())
                .unwrap()["sessions"][0]["down_bytes"],
            3
        );
        drop(stats);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn capacity_recycles_the_oldest_history_in_bounded_commits() {
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        c.execute("INSERT INTO settings VALUES(1,'{}',1)", [])
            .unwrap();
        c.execute(
            "INSERT INTO host VALUES(1,100,'cpu',1,1,1),(1,900,'cpu',2,1,2)",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO users VALUES(300,200,'alice','alice',10,20,1,0)",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO sessions VALUES('1',100,150,'alice','alice','p',1,2)",
            [],
        )
        .unwrap();
        for expected in [100, 150, 200] {
            let tx = c.transaction().unwrap();
            assert_eq!(reclaim_capacity(&tx, 16 * MIB, 1000, true).unwrap(), 1);
            tx.commit().unwrap();
            let sql = match expected {
                100 => "SELECT COUNT(*) FROM host WHERE t=100",
                150 => "SELECT COUNT(*) FROM sessions WHERE ended=150",
                _ => "SELECT COUNT(*) FROM users WHERE t=200",
            };
            assert_eq!(c.query_row(sql, [], |r| r.get::<_, u64>(0)).unwrap(), 0);
        }
        assert_eq!(
            c.query_row("SELECT COUNT(*) FROM host WHERE t=900", [], |r| r
                .get::<_, u64>(0))
                .unwrap(),
            1
        );
        assert_eq!(
            c.query_row("SELECT COUNT(*) FROM settings", [], |r| r.get::<_, u64>(0))
                .unwrap(),
            1
        );
        assert_eq!(capacity_status(Some(&c)).unwrap()["deleted_rows"], 3);
        let tx = c.transaction().unwrap();
        assert_eq!(reclaim_capacity(&tx, 16 * MIB, 1001, false).unwrap(), 0);
        tx.commit().unwrap();
    }

    #[test]
    fn full_database_accepts_new_history_after_capacity_reclamation() {
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        let pages: u64 = c.query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap();
        let size: u64 = c.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap();
        let cap = (pages + 40) * size;
        apply_storage_limit(&c, cap).unwrap();
        let profile = "x".repeat(size as usize);
        let mut inserted = 0u64;
        for i in 1..1000u64 {
            match c.execute(
                "INSERT INTO sessions VALUES(?1,0,?2,'alice','alice',?3,1,1)",
                params![i.to_string(), i, profile],
            ) {
                Ok(_) => inserted = i,
                Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) => break,
                Err(e) => panic!("{e}"),
            }
        }
        assert!(inserted > 0 && inserted < 999);
        let tx = c.transaction().unwrap();
        assert!(reclaim_capacity(&tx, cap, 1001, true).unwrap() > 0);
        tx.commit().unwrap();
        c.execute(
            "INSERT INTO sessions VALUES('new',0,1001,'alice','alice',?1,1,1)",
            [&profile],
        )
        .unwrap();
        assert_eq!(
            c.query_row("SELECT MAX(ended) FROM sessions", [], |r| r
                .get::<_, u64>(0))
                .unwrap(),
            1001
        );
        assert!(
            c.query_row("PRAGMA page_count", [], |r| r.get::<_, u64>(0))
                .unwrap()
                * size
                <= cap
        );
    }

    #[test]
    fn only_a_new_counter_after_a_successful_snapshot_starts_at_zero() {
        let empty = HashMap::new();
        let mut current = HashMap::new();
        for (key, started) in [
            ("new", Some(115)),
            ("legacy", None),
            ("old", Some(99)),
            ("future", Some(401)),
        ] {
            current.insert(
                key.to_string(),
                UserUsage {
                    counter_started: started,
                    used_down: 10,
                    used_up: 50,
                    sessions: 1,
                    ..Default::default()
                },
            );
        }
        assert!(usage_deltas(&empty, &current, None, 400).is_empty());
        assert_eq!(
            usage_deltas(&empty, &current, Some(100), 400),
            vec![(
                "new".to_string(),
                UsageDelta {
                    down: 10,
                    up: 50,
                    sessions: 1,
                    gap: 0
                }
            )]
        );
        assert!(usage_deltas(&current, &current, Some(400), 700).is_empty());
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
        assert_eq!(
            usage_deltas(&old, &new, Some(100), 400),
            vec![(
                "alice".into(),
                UsageDelta {
                    down: 0,
                    up: 0,
                    sessions: 0,
                    gap: 1
                }
            )]
        );
        assert!(usage_deltas(&HashMap::new(), &new, Some(100), 400).is_empty());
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
    fn report_offset_validates_and_defaults_to_utc_for_legacy_settings() {
        assert_eq!(Settings::default().report_utc_offset_minutes, 0);
        for minutes in [-735, 841, 1, 347] {
            assert!(Settings {
                report_utc_offset_minutes: minutes,
                ..Settings::default()
            }
            .validate()
            .is_err());
        }
        for minutes in [-720, -210, 0, 180, 345, 840] {
            assert!(Settings {
                report_utc_offset_minutes: minutes,
                ..Settings::default()
            }
            .validate()
            .is_ok());
        }
    }

    #[test]
    fn quarter_hour_upgrade_bootstraps_old_detail_once_and_retains_utc_totals() {
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        let start = 100 * DAY;
        c.execute(
            "INSERT INTO users VALUES(300,?1,'alice','alice',10,1,1,0)",
            [start],
        )
        .unwrap();
        c.execute(
            "INSERT INTO users VALUES(86400,?1,'alice','alice',10,1,1,0)",
            [start],
        )
        .unwrap();
        {
            let tx = c.transaction().unwrap();
            write_user_observation(
                &tx,
                start + 300,
                "alice",
                "alice",
                &UsageDelta {
                    down: 20,
                    up: 2,
                    sessions: 1,
                    gap: 0,
                },
            )
            .unwrap();
            write_user_observation(
                &tx,
                start + 600,
                "alice",
                "alice",
                &UsageDelta {
                    down: 30,
                    up: 3,
                    sessions: 1,
                    gap: 1,
                },
            )
            .unwrap();
            tx.commit().unwrap();
        }
        for resolution in [300, CALENDAR_DETAIL, DAY] {
            let result:(u64,u64,u64,u64)=c.query_row("SELECT SUM(down),SUM(up),SUM(sessions),SUM(discontinuities) FROM users WHERE resolution=?1",[resolution],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
            assert_eq!(result, (60, 6, 3, 1));
        }
        {
            let tx = c.transaction().unwrap();
            prune_history(
                &tx,
                Settings {
                    user_five_minute_days: 1,
                    user_daily_days: 5,
                    ..Settings::default()
                },
                start + 2 * DAY,
            )
            .unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(
            c.query_row("SELECT COUNT(*) FROM users WHERE resolution=300", [], |r| r
                .get::<_, u64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            c.query_row("SELECT COUNT(*) FROM users WHERE resolution=900", [], |r| r
                .get::<_, u64>(0))
                .unwrap(),
            1
        );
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
        assert!(history
            .session_history("alice-2", 0, t, 50, 0, SessionFilter::default())
            .unwrap()["sessions"]
            .as_array()
            .unwrap()
            .is_empty());
        let first = history
            .session_history("alice-1", 0, t, 1, 0, SessionFilter::default())
            .unwrap();
        assert_eq!(first["sessions"][0]["down_bytes"], 250);
        assert_eq!(first["has_more"], true);
    }
}
