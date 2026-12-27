//! Linux clients under the same uid share a volatile kernel-buffer ceiling.
//! Each socket owns a locked, sparse tmpfs inode. Its length records the
//! reservation (raw Linux receive + send bytes), without storing payloads.
use crate::state_storage::state_dir::Directory;
use portable_atomic::{AtomicU64, Ordering};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MIB: u64 = 1024 * 1024;
static NEXT: AtomicU64 = AtomicU64::new(0);

fn memory_ceiling(total: u64, available: u64, handover: bool) -> u64 {
    let floor = (total / 8).min(24 * MIB);
    let fraction = if handover { 4 } else { 6 };
    // Socket limits are ceilings, not resident memory. Account for both
    // directions at their raw Linux values and preserve a free-memory floor.
    (total / fraction).min(available.saturating_sub(floor).saturating_mul(2))
}

fn total_memory() -> Option<u64> {
    let text = fs::read_to_string("/proc/meminfo").ok()?;
    super::parse_memory_field(&text, "MemTotal:")
}

fn tmpfs(path: &Path) -> bool {
    use std::os::fd::AsRawFd;
    let Ok(dir) = File::open(path) else {
        return false;
    };
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the live directory fd and writable statfs stay valid for this call.
    unsafe {
        libc::fstatfs(dir.as_raw_fd(), stat.as_mut_ptr()) == 0
            && stat.assume_init().f_type as u64 == 0x0102_1994
    }
}

pub(super) struct Lease {
    directory: Directory,
    file: File,
    name: String,
}

// No shared directory and a temporarily busy directory have different semantics.
// Keep the latter on the shared policy, including while its first file is pending.
pub(super) struct Registration {
    state: State,
    retry_bytes: Option<u32>,
}

enum State {
    Pending(PathBuf),
    Active(Lease),
}

impl Registration {
    pub(super) fn open(initial: u64) -> Option<Box<Self>> {
        // SAFETY: geteuid has no pointer arguments.
        let uid = unsafe { libc::geteuid() };
        let base = if uid == 0 {
            PathBuf::from("/var/run")
        } else {
            PathBuf::from(format!("/run/user/{uid}"))
        };
        let base = fs::canonicalize(base).ok()?;
        if !tmpfs(&base) {
            return None;
        }
        Self::start(base.join("qeli-udp-budget"), initial).map(Box::new)
    }

    pub(super) fn start(path: PathBuf, initial: u64) -> Option<Self> {
        let state = match Lease::create(&path, initial) {
            Ok(lease) => State::Active(lease),
            Err(error) if contended(&error) => State::Pending(path),
            Err(_) => return None,
        };
        Some(Self {
            state,
            retry_bytes: None,
        })
    }

    // Some(0) means register the actual queue only, e.g. fixed or OS default.
    pub(super) fn retry(&mut self, actual: u64) -> Option<u32> {
        if let State::Pending(path) = &self.state {
            let Ok(lease) = Lease::create(path, actual) else {
                return Some(0);
            };
            self.state = State::Active(lease);
        }
        self.retry_bytes.take()
    }

    pub(super) fn needs_retry(&self) -> bool {
        matches!(self.state, State::Pending(_)) || self.retry_bytes.is_some()
    }

    pub(super) fn grow(
        &mut self,
        requested: u32,
        desired: u64,
        available: u64,
        handover: bool,
    ) -> Option<u64> {
        let State::Active(lease) = &self.state else {
            self.retry_bytes = Some(requested);
            return None;
        };
        let ceiling = memory_ceiling(total_memory()?, available, handover);
        let result = lease.reserve(desired, ceiling);
        self.retry_bytes = result.as_ref().is_err_and(contended).then_some(requested);
        result.ok()
    }

    pub(super) fn reconcile(&self, actual: u64) {
        if let State::Active(lease) = &self.state {
            lease.reconcile(actual);
        }
    }
}

fn contended(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<std::fs::TryLockError>(),
        Some(std::fs::TryLockError::WouldBlock)
    )
}

impl Lease {
    fn create(path: &Path, initial: u64) -> anyhow::Result<Self> {
        let directory = Directory::open(path)?;
        let meta = fs::metadata(path)?;
        // SAFETY: geteuid has no pointer arguments.
        anyhow::ensure!(meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0);
        let lock = File::open(path)?;
        lock.try_lock()?;
        let name = format!(
            "lease-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
            rand::random::<u64>()
        );
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(directory.journal_path(&name)?)?;
        file.try_lock()?;
        file.set_len(initial)?;
        Ok(Self {
            directory,
            file,
            name,
        })
    }

    fn reserve(&self, desired: u64, ceiling: u64) -> anyhow::Result<u64> {
        let path = self.directory.journal_path(&self.name)?;
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("missing lease directory"))?;
        let lock = File::open(parent)?;
        lock.try_lock()?;
        let mut other = 0u64;
        for item in fs::read_dir(parent)? {
            let item = item?;
            let name = item.file_name();
            if name == std::ffi::OsStr::new(&self.name)
                || !name.to_string_lossy().starts_with("lease-")
            {
                continue;
            }
            let entry = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(item.path())?;
            let meta = entry.metadata()?;
            anyhow::ensure!(
                meta.is_file() && meta.nlink() == 1 && meta.uid() == self.file.metadata()?.uid()
            );
            match entry.try_lock() {
                Ok(()) => fs::remove_file(item.path())?,
                Err(std::fs::TryLockError::WouldBlock) => other = other.saturating_add(meta.len()),
                Err(e) => return Err(e.into()),
            }
        }
        let next = desired.min(ceiling.saturating_sub(other));
        if next > self.file.metadata()?.len() {
            self.file.set_len(next)?;
        }
        Ok(next)
    }

    pub(super) fn reconcile(&self, actual: u64) {
        // A failed shrink leaves the previous, conservative accounting in force.
        let _ = self.file.set_len(actual);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Ok(path) = self.directory.journal_path(&self.name) {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn competing_clients_and_stale_leases() {
        let root = std::env::temp_dir().join(format!(
            "qeli-udp-budget-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let a = Lease::create(&root, MIB).unwrap();
        let b = Lease::create(&root, MIB).unwrap();
        let limit = 32 * MIB;
        assert_eq!(a.reserve(20 * MIB, limit).unwrap(), 20 * MIB);
        assert_eq!(b.reserve(20 * MIB, limit).unwrap(), 12 * MIB);
        drop(a);
        fs::write(root.join("lease-stale"), b"test").unwrap();
        assert_eq!(b.reserve(20 * MIB, limit).unwrap(), 20 * MIB);
        assert!(!root.join("lease-stale").exists());
        drop(b);
        fs::remove_dir(root).unwrap();
    }
    #[test]
    fn bounded_on_small_hosts() {
        assert_eq!(memory_ceiling(240 * MIB, 24 * MIB, false), 0);
        assert_eq!(memory_ceiling(240 * MIB, 45 * MIB, false), 40 * MIB);
        assert_eq!(memory_ceiling(240 * MIB, 45 * MIB, true), 42 * MIB);
    }
}
