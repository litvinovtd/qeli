//! Outbound client tunnels driven by the web panel: this box can dial OUT to other
//! qeli servers (a "client" role alongside, or instead of, the server role).
//!
//! Profiles are stored as `/etc/qeli/clients/<name>.conf` — the same flat-INI a
//! `qeli://` link expands into. Connecting spawns `qeli client -c <file>` as a child
//! process (it inherits the supervisor's `CAP_NET_ADMIN`, so it can bring up its TUN
//! and routes); disconnecting sends it SIGTERM so it restores DNS/routes and exits.
//! Each tunnel's stdout/stderr is captured to `/var/log/qeli/client-<name>.log` for
//! the panel's status view. `kill_on_drop` is a safety net if the supervisor dies.

use std::collections::HashMap;
use std::io;
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

pub const CLIENTS_DIR: &str = "/etc/qeli/clients";

/// Per-process handle for a running tunnel.
pub struct ClientManager {
    /// profile name -> running child. Absent = not connected.
    running: Mutex<HashMap<String, Arc<Mutex<ManagedClient>>>>,
    allow_outbound: bool,
    cleanup: std::sync::Mutex<HashMap<String, CleanupFailure>>,
    /// Closes admission and preserves the first shutdown deadline across cancelled waiters.
    shutdown_deadline: std::sync::OnceLock<tokio::time::Instant>,
    shutdown_failures: std::sync::Mutex<crate::server_shutdown::Failures>,
    shutdown_waiter: Mutex<()>,
}

const LOG_LIMIT: u64 = 4 * 1024 * 1024;

struct ManagedClient {
    child: Child,
    attempt: String,
    device: String,
    wire: ClientWire,
    capture: Option<LogCapture>,
    stopping: bool,
}

#[derive(Clone)]
struct CleanupFailure {
    device: String,
    error: String,
}

#[derive(Clone)]
pub(crate) struct ClientWire {
    pub protocol: String,
    pub mode: String,
}

pub(crate) struct ClientObservation {
    pub running: bool,
    pub attempt: Option<String>,
    pub wire: Option<ClientWire>,
    pub cleanup_error: Option<String>,
}

struct LogCapture {
    reader: UnixStream,
    task: tokio::task::JoinHandle<io::Result<u64>>,
}

impl LogCapture {
    fn start(command: &mut Command, path: &Path) -> io::Result<Self> {
        let mut log = crate::logging::RotatingLog::open_with_limit(path, LOG_LIMIT)?;
        let (reader, writer) = UnixStream::pair()?;
        let mut input = reader.try_clone()?;
        command
            .stdout(Stdio::from(OwnedFd::from(writer.try_clone()?)))
            .stderr(Stdio::from(OwnedFd::from(writer)));
        let task = tokio::task::spawn_blocking(move || io::copy(&mut input, &mut log));
        Ok(Self { reader, task })
    }

    async fn finish(&mut self) -> anyhow::Result<()> {
        // After the child exits, EOF drains its last log records. A descendant
        // may retain a writer, so interrupt the reader after a bounded grace.
        if let Ok(result) = tokio::time::timeout(Duration::from_secs(1), &mut self.task).await {
            result??;
            return Ok(());
        }
        self.reader.shutdown(Shutdown::Read)?;
        let result = tokio::time::timeout(Duration::from_secs(1), &mut self.task)
            .await
            .map_err(|_| anyhow::anyhow!("client log capture is still draining"))?;
        result??;
        Ok(())
    }
}

impl Drop for LogCapture {
    fn drop(&mut self) {
        let _ = self.reader.shutdown(Shutdown::Read);
    }
}

impl Default for ClientManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientManager {
    pub fn new() -> Self {
        Self::with_outbound(true)
    }

    pub(crate) fn with_outbound(allow_outbound: bool) -> Self {
        ClientManager {
            running: Mutex::new(HashMap::new()),
            allow_outbound,
            cleanup: std::sync::Mutex::new(HashMap::new()),
            shutdown_deadline: std::sync::OnceLock::new(),
            shutdown_failures: std::sync::Mutex::new(Default::default()),
            shutdown_waiter: Mutex::new(()),
        }
    }

    /// Validate a profile name: a single path segment of `[A-Za-z0-9._-]`, so it
    /// can't escape CLIENTS_DIR or inject shell/path tricks.
    pub fn valid_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 64
            && name != "."
            && name != ".."
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    }

    pub fn profile_path(name: &str) -> String {
        format!("{CLIENTS_DIR}/{name}.conf")
    }

    pub fn log_path(name: &str) -> String {
        format!("/var/log/qeli/client-{name}.log")
    }

    /// Private machine-readable diagnostics written by the spawned client. Keep the file
    /// beside the configured control socket so a non-root/custom-runtime installation uses
    /// one writable runtime directory for all panel IPC instead of falling back to /var/run.
    pub fn status_path(name: &str) -> String {
        let control = crate::server::control::control_socket_path();
        let dir = std::path::Path::new(&control)
            .parent()
            .unwrap_or_else(|| std::path::Path::new("/var/run/qeli"));
        dir.join(format!("client-{name}.status.json"))
            .to_string_lossy()
            .to_string()
    }

    /// Names of all stored client profiles (files in CLIENTS_DIR ending in `.conf`).
    pub fn list_profiles() -> Vec<String> {
        Self::list_profiles_checked().unwrap_or_else(|error| {
            log::warn!("cannot list outbound client profiles: {error}");
            Vec::new()
        })
    }

    pub(crate) fn list_profiles_checked() -> io::Result<Vec<String>> {
        Self::list_profiles_at(Path::new(CLIENTS_DIR))
    }

    fn list_profiles_at(path: &Path) -> io::Result<Vec<String>> {
        let mut out = Vec::new();
        let rd = match std::fs::read_dir(path) {
            Ok(rd) => rd,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(out),
            Err(error) => return Err(error),
        };
        for entry in rd {
            let e = entry?;
            if let Some(n) = e.file_name().to_str().and_then(|f| f.strip_suffix(".conf")) {
                if Self::valid_name(n) {
                    out.push(n.to_string());
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// Runtime ownership is independent of files that an operator may remove.
    pub(crate) async fn managed_names(&self) -> Vec<String> {
        let mut names: Vec<_> = self.running.lock().await.keys().cloned().collect();
        names.extend(
            crate::util::lock_or_recover(&self.cleanup, "outbound client cleanup")
                .keys()
                .cloned(),
        );
        names.sort();
        names.dedup();
        names
    }

    /// Does this profile carry `autostart = true` in its `[qeli]` section? Reads the
    /// file fresh (the panel rewrites it on every save), so it reflects the on-disk
    /// truth — a hand-edited file works exactly the same as a panel toggle.
    pub fn profile_autostarts(name: &str) -> bool {
        Self::profile_autostarts_file(std::path::Path::new(&Self::profile_path(name)))
    }

    fn profile_autostarts_file(path: &std::path::Path) -> bool {
        crate::config_source::load_bounded(path, crate::transport_core::MAX_CONFIG_BYTES as u64)
            .ok()
            .map(|snapshot| snapshot.into_parts().0)
            .and_then(|s| crate::config::parse_client_config_strict(&s).ok())
            .map(|c| c.autostart)
            .unwrap_or(false)
    }

    /// Names of profiles flagged for autostart.
    pub fn autostart_names() -> Vec<String> {
        Self::list_profiles()
            .into_iter()
            .filter(|n| Self::profile_autostarts(n))
            .collect()
    }

    /// Connect every autostart-flagged profile (best-effort) — called once the
    /// supervisor is up. A client tunnel dials a REMOTE server, so it doesn't depend
    /// on the local server profiles being up; failures are logged, not fatal.
    pub async fn start_autostart(&self) {
        for name in Self::autostart_names() {
            match self.connect(&name).await {
                Ok(()) => log::info!("autostart: client tunnel '{name}' connecting"),
                Err(e) => log::warn!("autostart: client tunnel '{name}' failed: {e}"),
            }
        }
    }

    pub(crate) async fn observation(&self, name: &str) -> ClientObservation {
        let mut running = self.running.lock().await;
        let (alive, attempt, wire, reap) = match running.get(name) {
            Some(owned) => match owned.try_lock() {
                Ok(mut process) => {
                    let alive = match process.child.try_wait() {
                        Ok(Some(status)) => {
                            self.remember_failed_exit(name, &process.device, status);
                            false
                        }
                        _ => true,
                    };
                    let reap = !alive
                        && !process.stopping
                        && process
                            .capture
                            .as_ref()
                            .is_none_or(|capture| capture.task.is_finished());
                    let current = alive && !process.stopping;
                    (
                        alive,
                        current.then(|| process.attempt.clone()),
                        current.then(|| process.wire.clone()),
                        reap,
                    )
                }
                // During graceful stop there can be no fresh readiness confirmation.
                Err(_) => (true, None, None, false),
            },
            None => (false, None, None, false),
        };
        if reap {
            running.remove(name);
        }
        ClientObservation {
            running: alive,
            attempt,
            wire,
            cleanup_error: self.cleanup_failure(name).map(|failure| failure.error),
        }
    }

    pub async fn is_running(&self, name: &str) -> bool {
        self.observation(name).await.running
    }

    fn cleanup_failure(&self, name: &str) -> Option<CleanupFailure> {
        crate::util::lock_or_recover(&self.cleanup, "outbound client cleanup")
            .get(name)
            .cloned()
    }

    /// Bring up the tunnel for `name`. No-op if already connected.
    pub async fn connect(&self, name: &str) -> anyhow::Result<()> {
        self.connect_if_revision(name, None).await
    }

    pub(crate) async fn connect_if_revision(
        &self,
        name: &str,
        expected_revision: Option<&str>,
    ) -> anyhow::Result<()> {
        self.check_admission()?;
        if !Self::valid_name(name) {
            anyhow::bail!("invalid client profile name");
        }
        let path = Self::profile_path(name);
        let mut running = self.running.lock().await;
        self.check_admission()?;
        if let Some(owned) = running.get(name).cloned() {
            {
                let Ok(mut process) = owned.try_lock() else {
                    anyhow::bail!("client tunnel '{name}' is stopping");
                };
                match process.child.try_wait()? {
                    Some(status) => {
                        if process
                            .capture
                            .as_ref()
                            .is_some_and(|capture| !capture.task.is_finished())
                        {
                            anyhow::bail!("client log capture is still draining");
                        }
                        self.remember_failed_exit(name, &process.device, status);
                    }
                    None if process.stopping => anyhow::bail!("client tunnel '{name}' is stopping"),
                    None => return Ok(()),
                }
            }
            running.remove(name);
        }
        let (snapshot, mode) = crate::config_source::load_client(&path)?;
        let (raw, trust) = snapshot.into_parts();
        let raw = zeroize::Zeroizing::new(raw);
        anyhow::ensure!(
            expected_revision.is_none_or(|revision| super::config_revision(&raw) == revision),
            "The client profile changed. Reload and review it before connecting."
        );
        let config = crate::config::parse_client_config_strict(&raw)?;
        if let Some(previous) = self.cleanup_failure(name) {
            anyhow::ensure!(
                previous.device == config.tun.name && !config.tun.attach_existing,
                "client tunnel '{name}' has unconfirmed cleanup on {}; recover the same client-owned interface",
                previous.device,
            );
        }
        let device = config.tun.name.clone();
        let startup = crate::config_source::seal_startup(&raw, &trust, mode)?;
        let exe = std::env::current_exe()
            .map_err(|e| anyhow::anyhow!("cannot resolve current_exe: {e}"))?;
        let log = Self::log_path(name);
        // Bind status snapshots to this exact execution. Keep old logs for diagnosis only.
        let attempt = format!("{:032x}", rand::random::<u128>());
        let status = Self::status_path(name);
        match std::fs::remove_file(&status) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => anyhow::bail!(
                "cannot remove stale client status {} before starting '{}': {}",
                status,
                name,
                error
            ),
        }
        let mut command = Command::new(&exe);
        command
            .arg("client")
            .arg("-c")
            .arg(&path)
            .arg("--startup-snapshot")
            .env("QELI_CLIENT_STATUS", status)
            .env("QELI_CLIENT_PROFILE", name)
            .env("QELI_CLIENT_ATTEMPT", &attempt)
            .env("QELI_CLIENT_STATUS_PROTO", &config.server.protocol)
            .stdin(Stdio::from(startup))
            .kill_on_drop(true);
        let capture = LogCapture::start(&mut command, Path::new(&log))?;
        let child = command
            .spawn()
            .map_err(|e| anyhow::anyhow!("failed to start client '{name}': {e}"))?;
        log::info!("Client tunnel '{name}' started (pid {:?})", child.id());
        let client = ManagedClient {
            child,
            attempt,
            device,
            // Report the wire mode of this exact startup snapshot, not a later edit on disk.
            wire: ClientWire {
                protocol: config.server.protocol.clone(),
                mode: config.obfuscation.mode.clone(),
            },
            capture: Some(capture),
            stopping: false,
        };
        running.insert(name.to_string(), Arc::new(Mutex::new(client)));
        Ok(())
    }

    fn remember_failed_exit(&self, name: &str, device: &str, status: std::process::ExitStatus) {
        if let Err(error) = check_client_exit(name, status) {
            self.remember_cleanup_failure(name, device, error.to_string());
        }
    }

    fn remember_cleanup_failure(&self, name: &str, device: &str, error: String) {
        crate::util::lock_or_recover(&self.cleanup, "outbound client cleanup")
            .entry(name.into())
            .or_insert_with(|| CleanupFailure {
                device: device.into(),
                error,
            });
    }

    pub(crate) fn auxiliary_paths(name: &str) -> Vec<String> {
        let log = Self::log_path(name);
        let mut paths = vec![Self::status_path(name)];
        paths.extend((1..=crate::logging::ARCHIVE_COUNT).map(|n| format!("{log}.{n}")));
        paths.push(format!("{log}.lock"));
        paths.push(log);
        paths
    }

    fn check_admission(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.allow_outbound,
            "outbound client profiles are unavailable with [server] firewall = external"
        );
        if self.shutdown_deadline.get().is_some() {
            anyhow::bail!("client manager is shutting down; new tunnels are not admitted");
        }
        Ok(())
    }

    /// Keep the original Child in the registry through wait and cancellation. A concurrent
    /// Connect cannot replace a tunnel whose DNS/routes may still be undergoing cleanup.
    pub async fn disconnect(&self, name: &str) -> anyhow::Result<()> {
        let deadline = self
            .shutdown_deadline
            .get()
            .copied()
            .unwrap_or_else(|| tokio::time::Instant::now() + std::time::Duration::from_secs(5));
        let owned = self.running.lock().await.get(name).cloned();
        match owned {
            None => match self.cleanup_failure(name) {
                Some(failure) => anyhow::bail!("{}", failure.error),
                None => Ok(()),
            },
            Some(owned) => self.stop_owned(name, &owned, deadline).await,
        }
    }

    async fn stop_owned(
        &self,
        name: &str,
        owned: &Arc<Mutex<ManagedClient>>,
        deadline: tokio::time::Instant,
    ) -> anyhow::Result<()> {
        let mut process = owned.lock().await;
        {
            // Multiple stop requests can have captured the same child. A late
            // waiter must not update the outcome for a replacement process.
            let running = self.running.lock().await;
            if !running
                .get(name)
                .is_some_and(|current| Arc::ptr_eq(current, owned))
            {
                return match self.cleanup_failure(name) {
                    Some(failure) => Err(anyhow::anyhow!("{}", failure.error)),
                    None => Ok(()),
                };
            }
        }
        process.stopping = true;
        let stopped = stop_client(name, &mut process.child, deadline).await;
        if process.child.id().is_some() {
            return stopped;
        }
        if let Err(error) = &stopped {
            self.remember_cleanup_failure(name, &process.device, error.to_string());
        }
        if let Some(capture) = process.capture.as_mut() {
            match capture.finish().await {
                Err(error) if !capture.task.is_finished() => return Err(error),
                result => {
                    process.capture = None;
                    if let Err(error) = result {
                        log::warn!("Client tunnel '{name}' log capture failed: {error}");
                    }
                }
            }
        }
        let mut running = self.running.lock().await;
        let result = if stopped.is_ok() {
            if let Some(previous) = self.cleanup_failure(name) {
                let recovered = crate::outbound_status::read(&Self::status_path(name), name)
                    .is_some_and(|status| {
                        status["attempt"].as_str() == Some(process.attempt.as_str())
                            && status["device"].as_str() == Some(previous.device.as_str())
                            && status["state"] == "stopped"
                            && status["network_recovered"] == true
                    });
                if recovered {
                    crate::util::lock_or_recover(&self.cleanup, "outbound client cleanup")
                        .remove(name);
                    Ok(())
                } else {
                    Err(anyhow::anyhow!("{}", previous.error))
                }
            } else {
                Ok(())
            }
        } else {
            stopped
        };
        running.remove(name);
        result
    }

    /// Signal every owned tunnel, sharing one grace period including registry admission.
    /// Cancelled waiters keep the Child handles and original deadline for a later retry.
    pub async fn shutdown_all(&self) -> anyhow::Result<()> {
        self.shutdown_with_grace(std::time::Duration::from_secs(5))
            .await
    }

    /// Close Connect/autostart immediately when the supervisor begins stopping its worker.
    /// This is synchronous so admission cannot remain open while that child is awaited.
    pub(crate) fn request_shutdown(&self) {
        self.request_shutdown_with_grace(std::time::Duration::from_secs(5));
    }

    fn request_shutdown_with_grace(&self, grace: std::time::Duration) -> tokio::time::Instant {
        *self
            .shutdown_deadline
            .get_or_init(|| tokio::time::Instant::now() + grace)
    }

    async fn shutdown_with_grace(&self, grace: std::time::Duration) -> anyhow::Result<()> {
        let deadline = self.request_shutdown_with_grace(grace);
        let _waiter = self.shutdown_waiter.lock().await;
        let owned: Vec<_> = self
            .running
            .lock()
            .await
            .iter()
            .map(|(name, child)| (name.clone(), child.clone()))
            .collect();
        let mut pending: Vec<_> = owned
            .iter()
            .map(|(name, owned)| {
                let stop = self.stop_owned(name, owned, deadline);
                (name, Some(Box::pin(stop)))
            })
            .collect();
        // Poll all borrowed children before waiting. No detached task owns a handle,
        // so dropping this waiter cannot release or lose the running registry entries.
        std::future::poll_fn(|cx| {
            use std::future::Future;
            for (name, waiting) in &mut pending {
                if let Some(future) = waiting {
                    if let std::task::Poll::Ready(result) = future.as_mut().poll(cx) {
                        self.shutdown_failures
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .record(name, result);
                        *waiting = None;
                    }
                }
            }
            if pending.iter().all(|(_, waiting)| waiting.is_none()) {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        })
        .await;
        drop(pending);
        self.shutdown_failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .result()
    }
}

async fn stop_client(
    name: &str,
    child: &mut Child,
    deadline: tokio::time::Instant,
) -> anyhow::Result<()> {
    // Reap first; never signal an exited child's numeric PID after it may be reused.
    if child.try_wait()?.is_none() {
        if let Some(pid) = child.id() {
            if unsafe { libc::kill(pid as i32, libc::SIGTERM) } != 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    anyhow::bail!("cannot signal client tunnel '{name}': {error}");
                }
            }
        }
    }
    let status = match tokio::time::timeout_at(deadline, child.wait()).await {
        Ok(result) => result?,
        Err(_) => {
            child.start_kill()?;
            child.wait().await?;
            anyhow::bail!("client tunnel '{name}' exceeded shutdown grace; forced termination cannot confirm cleanup");
        }
    };
    check_client_exit(name, status)?;
    log::info!("Client tunnel '{name}' stopped");
    Ok(())
}

fn check_client_exit(name: &str, status: std::process::ExitStatus) -> anyhow::Result<()> {
    anyhow::ensure!(
        status.success(),
        "client tunnel '{name}' exited with {status}; cleanup was not confirmed"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{ClientManager, LogCapture, ManagedClient, LOG_LIMIT};
    use std::sync::Arc;
    use tokio::sync::Mutex;

    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::process::{Child, Command};

    #[test]
    fn profile_listing_distinguishes_missing_directory_and_read_failure() {
        let path = std::env::temp_dir().join(format!(
            "qeli-client-list-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        assert!(ClientManager::list_profiles_at(&path).unwrap().is_empty());
        std::fs::write(&path, "fixture").unwrap();
        let result = ClientManager::list_profiles_at(&path);
        std::fs::remove_file(&path).unwrap();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn external_server_does_not_spawn_outbound_clients() {
        let manager = ClientManager::with_outbound(false);
        let error = manager.connect("fixture").await.unwrap_err();
        assert!(error.to_string().contains("firewall = external"));
        assert!(manager.running.lock().await.is_empty());
    }

    async fn ready_child(script: &str) -> Child {
        let mut child = Command::new("sh")
            .args(["-c", script])
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut line = String::new();
        tokio::time::timeout(
            Duration::from_secs(2),
            BufReader::new(child.stdout.take().unwrap()).read_line(&mut line),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(line.trim(), "ready");
        child
    }

    fn fixture_child(child: Child) -> Arc<Mutex<ManagedClient>> {
        Arc::new(Mutex::new(ManagedClient {
            child,
            attempt: "fixture".into(),
            device: "fixture0".into(),
            wire: super::ClientWire {
                protocol: "udp".into(),
                mode: "fake-tls".into(),
            },
            capture: None,
            stopping: false,
        }))
    }

    #[tokio::test]
    async fn observation_reports_only_the_current_outbound_wire() {
        let manager = ClientManager::new();
        let child = ready_child("echo ready; exec sleep 30").await;
        let process = fixture_child(child);
        manager
            .running
            .lock()
            .await
            .insert("fixture".into(), process.clone());

        let live = manager.observation("fixture").await;
        assert!(live.running);
        assert_eq!(live.attempt.as_deref(), Some("fixture"));
        let live_wire = live.wire.unwrap();
        assert_eq!(live_wire.protocol, "udp");
        assert_eq!(live_wire.mode, "fake-tls");

        let mut guard = process.lock().await;
        let busy = manager.observation("fixture").await;
        assert!(busy.running && busy.wire.is_none());
        guard.stopping = true;
        drop(guard);
        let stopping = manager.observation("fixture").await;
        assert!(stopping.running && stopping.wire.is_none());
        assert!(stopping.attempt.is_none());
    }

    #[tokio::test]
    async fn failed_stop_remains_failed_after_child_has_been_reaped() {
        let manager = ClientManager::new();
        let child = ready_child("trap '' TERM; echo ready; exec sleep 30").await;
        manager
            .running
            .lock()
            .await
            .insert("forced".into(), fixture_child(child));
        manager.request_shutdown_with_grace(Duration::ZERO);
        let first = manager.disconnect("forced").await.unwrap_err().to_string();
        assert!(first.contains("forced termination"), "{first}");
        let status = manager.observation("forced").await;
        assert!(!status.running);
        assert_eq!(status.cleanup_error.as_deref(), Some(first.as_str()));
        assert_eq!(
            manager.disconnect("forced").await.unwrap_err().to_string(),
            first
        );
    }

    #[tokio::test]
    async fn observation_preserves_an_unsolicited_exit_failure_before_reaping() {
        let manager = ClientManager::new();
        for (name, code) in [("failed", "23"), ("clean", "0")] {
            let mut child = Command::new("sh")
                .args(["-c", &format!("exit {code}")])
                .spawn()
                .unwrap();
            child.wait().await.unwrap();
            manager
                .running
                .lock()
                .await
                .insert(name.into(), fixture_child(child));
        }
        let failed = manager.observation("failed").await;
        assert!(!failed.running);
        assert!(!manager.running.lock().await.contains_key("failed"));
        let error = failed.cleanup_error.unwrap();
        assert!(error.contains("23"), "{error}");
        assert_eq!(
            manager.disconnect("failed").await.unwrap_err().to_string(),
            error
        );
        assert!(manager.observation("clean").await.cleanup_error.is_none());
        manager.disconnect("clean").await.unwrap();
    }

    #[tokio::test]
    async fn managed_log_rotates_while_the_process_is_alive() {
        let directory =
            std::env::temp_dir().join(format!("qeli-capture-{}", rand::random::<u64>()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("client.log");
        let archive = directory.join("client.log.1");
        let mut command = Command::new("sh");
        command
            .args([
                "-c",
                "head -c 5000000 /dev/zero; printf 'last stderr\n' >&2; exec sleep 30",
            ])
            .kill_on_drop(true);
        let mut capture = LogCapture::start(&mut command, &path).unwrap();
        let mut child = command.spawn().unwrap();
        drop(command);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !archive.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert!(child.try_wait().unwrap().is_none());
        assert!(std::fs::metadata(&archive).unwrap().len() <= LOG_LIMIT);
        assert!(std::fs::metadata(&path).unwrap().len() <= LOG_LIMIT);
        child.kill().await.unwrap();
        capture.finish().await.unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn shutdown_signals_all_children_with_one_grace_and_reports_forced_kill() {
        let manager = ClientManager::new();
        for name in ["one", "two", "three"] {
            let child = ready_child("trap '' TERM; echo ready; exec sleep 30").await;
            manager
                .running
                .lock()
                .await
                .insert(name.into(), fixture_child(child));
        }
        let started = tokio::time::Instant::now();
        let error = manager
            .shutdown_with_grace(Duration::from_millis(150))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            started.elapsed() < Duration::from_millis(350),
            "sequential grace: {:?}",
            started.elapsed()
        );
        for name in ["one", "two", "three"] {
            assert!(error.contains(name), "{error}");
        }
        assert!(error.contains("forced termination"));
        assert!(manager.running.lock().await.is_empty());
        assert!(manager
            .connect("not-present")
            .await
            .unwrap_err()
            .to_string()
            .contains("shutting down"));
    }

    #[tokio::test]
    async fn disconnect_cancellation_keeps_child_owned_and_prevents_replacement() {
        let manager = ClientManager::new();
        let child = ready_child("trap '' TERM; echo ready; exec sleep 30").await;
        let pid = child.id();
        manager
            .running
            .lock()
            .await
            .insert("one".into(), fixture_child(child));
        let stopping = tokio::time::timeout(Duration::from_millis(20), manager.disconnect("one"));
        let observe = async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            assert!(
                tokio::time::timeout(Duration::from_millis(10), manager.is_running("one"))
                    .await
                    .unwrap()
            );
        };
        let (cancelled, ()) = tokio::join!(stopping, observe);
        assert!(cancelled.is_err());
        let owned = manager.running.lock().await.get("one").unwrap().clone();
        assert_eq!(owned.lock().await.child.id(), pid);
        manager
            .shutdown_with_grace(Duration::ZERO)
            .await
            .unwrap_err();
        assert!(manager.running.lock().await.is_empty());
    }

    #[tokio::test]
    async fn cancelled_shutdown_preserves_deadline_and_already_observed_errors() {
        let manager = ClientManager::new();
        let mut failed = ready_child("echo ready; exit 7").await;
        failed.wait().await.unwrap();
        let pending = ready_child("trap '' TERM; echo ready; exec sleep 30").await;
        manager.running.lock().await.extend([
            ("failed".into(), fixture_child(failed)),
            ("pending".into(), fixture_child(pending)),
        ]);
        assert!(tokio::time::timeout(
            Duration::from_millis(20),
            manager.shutdown_with_grace(Duration::from_millis(100))
        )
        .await
        .is_err());
        let deadline = *manager.shutdown_deadline.get().unwrap();
        assert!(manager
            .shutdown_failures
            .lock()
            .unwrap()
            .result()
            .unwrap_err()
            .to_string()
            .contains("failed"));
        tokio::time::sleep_until(deadline).await;
        let error = manager
            .shutdown_with_grace(Duration::from_secs(10))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(manager.shutdown_deadline.get(), Some(&deadline));
        assert!(
            error.contains("failed") && error.contains("pending"),
            "{error}"
        );
        assert!(manager.running.lock().await.is_empty());
    }

    #[tokio::test]
    async fn clean_signal_exit_allows_successful_shutdown() {
        let manager = ClientManager::new();
        let child =
            ready_child("trap 'exit 0' TERM; echo ready; while :; do sleep 0.02; done").await;
        manager
            .running
            .lock()
            .await
            .insert("clean".into(), fixture_child(child));
        manager.shutdown_all().await.unwrap();
        manager.shutdown_all().await.unwrap();
        assert!(manager.running.lock().await.is_empty());
    }

    #[tokio::test]
    async fn shutdown_closes_admission_before_registry_wait_and_keeps_that_deadline() {
        let manager = ClientManager::new();
        let registry = manager.running.lock().await;
        assert!(tokio::time::timeout(
            Duration::from_millis(10),
            manager.shutdown_with_grace(Duration::from_millis(10))
        )
        .await
        .is_err());
        let deadline = *manager.shutdown_deadline.get().unwrap();
        assert!(manager
            .connect("not-present")
            .await
            .unwrap_err()
            .to_string()
            .contains("shutting down"));
        drop(registry);
        manager.shutdown_all().await.unwrap();
        assert_eq!(manager.shutdown_deadline.get(), Some(&deadline));
    }

    #[test]
    fn autostart_reads_bounded_client_ini() {
        let path = std::env::temp_dir().join(format!(
            "qeli-autostart-{}-{}.conf",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(&path, "[qeli]\nserver = host:443\nautostart = true\n").unwrap();
        assert!(ClientManager::profile_autostarts_file(&path));
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(crate::transport_core::MAX_CONFIG_BYTES as u64 + 1)
            .unwrap();
        assert!(!ClientManager::profile_autostarts_file(&path));
        std::fs::remove_file(path).unwrap();
    }
    #[tokio::test]
    async fn supervisor_stop_reaps_clients_while_worker_is_still_waiting() {
        let manager = ClientManager::new();
        let child = ready_child("trap '' TERM; echo ready; exec sleep 30").await;
        manager
            .running
            .lock()
            .await
            .insert("one".into(), fixture_child(child));
        let (release_worker, worker_wait) = tokio::sync::oneshot::channel();
        let (clients_done, clients_wait) = tokio::sync::oneshot::channel();
        let stopping_manager = &manager;
        let mut coordinator = Box::pin(crate::server_shutdown::coordinate(
            |stopping| async move {
                // Same order as the supervisor's signal future: close admission,
                // announce stop, then continue owning and waiting for the worker.
                stopping_manager.request_shutdown_with_grace(Duration::from_millis(100));
                let _ = stopping.send(true);
                worker_wait.await.unwrap();
                Err::<(), _>(anyhow::anyhow!("worker failure fixture"))
            },
            || async {
                let result = manager.shutdown_all().await;
                let _ = clients_done.send(());
                result
            },
        ));
        tokio::select! {
            result = &mut coordinator => panic!("returned before worker exit: {result:?}"),
            result = tokio::time::timeout(Duration::from_secs(2), clients_wait) => result.unwrap().unwrap(),
        }
        assert!(
            manager.running.lock().await.is_empty(),
            "clients were left running until worker exit"
        );
        assert!(manager
            .connect("not-present")
            .await
            .unwrap_err()
            .to_string()
            .contains("shutting down"));
        release_worker.send(()).unwrap();
        let (worker, clients) = coordinator.await;
        let mut failures = crate::server_shutdown::Failures::default();
        failures.record("worker", worker);
        failures.record("outbound clients", clients);
        let message = failures.result().unwrap_err().to_string();
        assert!(
            message.contains("worker failure fixture") && message.contains("forced termination"),
            "{message}"
        );
    }
}
