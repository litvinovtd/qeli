//! Portable history is a standalone SQLite snapshot, never a copy of the live
//! database file without its WAL. No accounting or quota data is imported.
use super::*;
use anyhow::ensure;
use rusqlite::TransactionBehavior;

pub(crate) const MEMBER: &str = "statistics.sqlite3";

// A custom path inside the configuration tree would otherwise be archived or
// pruned as an ordinary file, even when the operator opted out of statistics.
pub(crate) fn check_archive_root(root: &Path) -> Result<()> {
    let path = database_path();
    let canonical = path.canonicalize().ok().or_else(|| {
        let parent = path.parent()?.canonicalize().ok()?;
        Some(parent.join(path.file_name()?))
    });
    let real_root = root.canonicalize().unwrap_or_else(|_| root.into());
    ensure!(
        !path.starts_with(root) && !canonical.is_some_and(|p| p.starts_with(real_root)),
        "Statistics database must be outside /etc/qeli for panel backups and restores"
    );
    Ok(())
}

fn schema(c: &Connection) -> Result<Vec<(String, String, String)>> {
    let mut statement = c.prepare(
        "SELECT type,name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name",
    )?;
    let rows = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn checked_snapshot(path: &Path) -> Result<Connection> {
    let metadata = std::fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file() && metadata.len() > 0,
        "Invalid statistics snapshot"
    );
    let source = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    source.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    let version: u32 = source.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    ensure!(version == 1, "Unsupported statistics database version");
    let reference = Connection::open_in_memory()?;
    reference.execute_batch(SCHEMA)?;
    ensure!(
        schema(&source)? == schema(&reference)?,
        "Unexpected statistics schema"
    );
    let check: String = source.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
    ensure!(check == "ok", "Corrupt statistics snapshot");
    let pages: u64 = source.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let size: u64 = source.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    ensure!(
        pages.checked_mul(size) == Some(metadata.len()),
        "Invalid statistics size"
    );
    Ok(source)
}

impl Statistics {
    #[cfg(test)]
    pub(crate) fn configure_backup_fixture(&self, path: &Path) -> Result<()> {
        open(path)?.execute("INSERT INTO host VALUES(1,2,'cpu',3,1,3)", [])?;
        self.configure_path(path.to_owned())
    }

    /// Only a private, newly created scratch directory may be used here.
    pub(crate) fn snapshot_to(&self, path: &Path, limit: u64) -> Result<bool> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        let Some(c) = inner.connection.as_ref() else {
            if let Some(path) = inner.path.as_ref() {
                ensure!(!path.try_exists()?, "Statistics database unavailable");
            }
            return Ok(false);
        };
        let pages: u64 = c.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let free: u64 = c.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
        let size: u64 = c.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        ensure!(
            pages.saturating_sub(free).saturating_mul(size) <= limit,
            "Statistics exceed archive limit"
        );
        c.execute(
            "VACUUM INTO ?1",
            [path.to_str().context("Invalid snapshot path")?],
        )?;
        drop(inner);
        ensure!(
            path.metadata()?.len() <= limit,
            "Statistics exceed archive limit"
        );
        Ok(true)
    }

    pub(crate) fn validate_snapshot(&self, path: &Path) -> Result<()> {
        checked_snapshot(path)?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        ensure!(inner.path.is_some(), "Statistics storage is not configured");
        ensure!(
            path.metadata()?.len() <= inner.settings.storage_limit()?,
            "Statistics exceed server storage limit"
        );
        Ok(())
    }

    // Check the destination after staging and taking the rollback snapshot.
    // Never open/create the live database merely to inspect a backup.
    pub(crate) fn preflight_restore(&self, path: &Path) -> Result<()> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        Self::check_destination(&mut inner, path)
    }

    fn check_destination(inner: &mut Inner, path: &Path) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let live = inner
            .path
            .as_deref()
            .context("Statistics storage is not configured")?;
        let size = path.metadata()?.len();
        ensure!(
            size <= inner.settings.storage_limit()?,
            "Statistics exceed server storage limit"
        );
        let name = path.to_str().context("Invalid snapshot path")?;
        ensure!(!name.contains(['?', '#', '%']), "Invalid snapshot path");
        if let Some(c) = inner.connection.as_mut() {
            ensure!(
                std::fs::symlink_metadata(live)?.is_file(),
                "Invalid statistics path"
            );
            check_free_space(live, size)?;
            check_write_space(live, c)?;
            c.transaction_with_behavior(TransactionBehavior::Immediate)?
                .rollback()?;
        } else {
            match std::fs::symlink_metadata(live) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
                Ok(_) => anyhow::bail!("Statistics database unavailable"),
            }
            // Probe the same filesystem even if recording has never been enabled.
            let parent = live.parent().context("Invalid statistics path")?;
            std::fs::create_dir_all(parent)?;
            check_free_space(parent, size)?;
            let probe = parent.join(format!(".qeli-restore-{:016x}", rand::random::<u64>()));
            let file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&probe)?;
            std::fs::remove_file(probe)?;
            file.set_len(1)?;
        }
        Ok(())
    }

    pub(crate) fn restore_history(&self, path: &Path) -> Result<()> {
        // The source is in the private staging directory and has passed the
        // schema and integrity checks. Only fixed tables are read from it.
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("Statistics state unavailable"))?;
        Self::check_destination(&mut inner, path)?;
        let live = inner
            .path
            .clone()
            .context("Statistics storage is not configured")?;
        let limit = inner.settings.storage_limit()?;
        if inner.connection.is_none() {
            ensure!(!live.try_exists()?, "Statistics database unavailable");
            inner.connection = Some(open(&live)?);
        }
        let c = inner.connection.as_mut().unwrap();
        check_write_space(&live, c)?;
        apply_storage_limit(c, limit)?;
        let name = path.to_str().context("Invalid snapshot path")?;
        c.execute(
            "ATTACH DATABASE ?1 AS history",
            [format!("file:{name}?mode=ro&immutable=1")],
        )?;
        let result = (|| -> Result<()> {
            let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(
                "DELETE FROM main.host; DELETE FROM main.users; DELETE FROM main.sessions;
                 DELETE FROM main.session_health; DELETE FROM main.capacity_eviction;
                 INSERT INTO main.host SELECT * FROM history.host;
                 INSERT INTO main.users SELECT * FROM history.users;
                 INSERT INTO main.sessions SELECT * FROM history.sessions;
                 INSERT INTO main.capacity_eviction SELECT * FROM history.capacity_eviction;",
            )?;
            tx.commit()?;
            Ok(())
        })();
        let detach = c.execute_batch("DETACH DATABASE history");
        result?;
        inner.baseline.clear();
        inner.baseline_at = None;
        inner.last_written = None;
        inner.last_pruned = 0;
        self.reports.clear();
        detach?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .join(format!("qeli-stats-backup-{:016x}", rand::random::<u64>()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn snapshot_includes_wal_and_restore_keeps_local_recording_policy() {
        let directory = Temp::new();
        let live = directory.0.join("live.db");
        let snapshot = directory.0.join(MEMBER);
        let stats = Statistics::default();
        stats.configure_path(live.clone()).unwrap();
        assert!(!stats.snapshot_to(&snapshot, MIB).unwrap());
        let db = open(&live).unwrap();
        db.execute_batch(
            "INSERT INTO host VALUES(1,2,'cpu',3,1,3);
            INSERT INTO users VALUES(300,1,'key','alice',10,20,1,0);
            INSERT INTO sessions VALUES('1',1,2,'alice','key','p',10,20);",
        )
        .unwrap();
        stats.configure_path(live.clone()).unwrap();
        assert!(stats.snapshot_to(&snapshot, MIB).unwrap());
        stats.validate_snapshot(&snapshot).unwrap();
        db.execute_batch("DELETE FROM host; DELETE FROM sessions; DELETE FROM users;")
            .unwrap();
        db.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(stats.preflight_restore(&snapshot).is_err());
        db.execute_batch("ROLLBACK").unwrap();
        stats.preflight_restore(&snapshot).unwrap();
        stats.restore_history(&snapshot).unwrap();
        for table in ["host", "users", "sessions"] {
            let count: u64 = db
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 1);
        }
        assert!(!stats.enabled());
        let fresh = Statistics::default();
        fresh.configure_path(directory.0.join("fresh.db")).unwrap();
        fresh.validate_snapshot(&snapshot).unwrap();
        fresh.preflight_restore(&snapshot).unwrap();
        assert!(!directory.0.join("fresh.db").exists());
        fresh.restore_history(&snapshot).unwrap();
        assert!(!fresh.enabled());
    }

    #[test]
    fn reject_invalid_or_unexpected_database_before_installation() {
        let directory = Temp::new();
        let live = directory.0.join("live.db");
        let source = directory.0.join(MEMBER);
        let stats = Statistics::default();
        stats.configure_path(live.clone()).unwrap();
        std::fs::write(&source, b"not sqlite").unwrap();
        assert!(stats.validate_snapshot(&source).is_err());
        std::fs::remove_file(&source).unwrap();
        let db = open(&source).unwrap();
        db.execute_batch("CREATE TABLE unexpected(id INTEGER)")
            .unwrap();
        assert!(stats.validate_snapshot(&source).is_err());
        assert!(!live.exists());
    }
}
