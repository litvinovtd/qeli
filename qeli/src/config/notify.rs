//! Notification settings use the shared INI grammar. Persisted configuration is INI only.
use super::format::{IniDoc, Section};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Which events a single channel sends. Individual events can be opt-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelEvents {
    #[serde(default = "d_true")]
    pub on_server_start: bool,
    #[serde(default = "d_true")]
    pub on_quota_breach: bool,
    #[serde(default)]
    pub on_access_revoked: bool,
    #[serde(default = "d_true")]
    pub on_login_lockout: bool,
    #[serde(default = "d_true")]
    pub on_auth_lockout: bool,
    #[serde(default = "d_true")]
    pub on_restore: bool,
    /// Client connect/disconnect can be high-volume, so these default OFF (opt-in)
    /// unlike the rare security/lifecycle events above.
    #[serde(default)]
    pub on_client_connect: bool,
    #[serde(default)]
    pub on_client_disconnect: bool,
    #[serde(default)]
    pub on_worker_unavailable: bool,
    #[serde(default)]
    pub on_worker_recovered: bool,
}

impl Default for ChannelEvents {
    fn default() -> Self {
        Self {
            on_server_start: true,
            on_quota_breach: true,
            on_access_revoked: false,
            on_login_lockout: true,
            on_auth_lockout: true,
            on_restore: true,
            on_client_connect: false,
            on_client_disconnect: false,
            on_worker_unavailable: false,
            on_worker_recovered: false,
        }
    }
}

/// A rule matches the selected level (or every emitted level) and its message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Any,
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    const ALL: [Self; 6] = [
        Self::Any,
        Self::Error,
        Self::Warn,
        Self::Info,
        Self::Debug,
        Self::Trace,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    fn from_record(level: log::Level) -> Self {
        match level {
            log::Level::Error => Self::Error,
            log::Level::Warn => Self::Warn,
            log::Level::Info => Self::Info,
            log::Level::Debug => Self::Debug,
            log::Level::Trace => Self::Trace,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogFilter {
    pub level: LogLevel,
    #[serde(default)]
    pub pattern: String,
}

pub(crate) struct LogMatcher([Option<regex::RegexSet>; 6]);

impl LogMatcher {
    pub(crate) fn compile(filters: &[LogFilter]) -> anyhow::Result<Self> {
        let mut patterns: [Vec<&str>; 6] = std::array::from_fn(|_| Vec::new());
        for (index, filter) in filters.iter().enumerate() {
            if filter.pattern.chars().any(char::is_control) {
                anyhow::bail!(
                    "rule {} contains a control character; use a regex escape",
                    index + 1
                );
            }
            patterns[filter.level as usize].push(&filter.pattern);
        }
        let mut sets = std::array::from_fn(|_| None);
        for (index, patterns) in patterns.into_iter().enumerate() {
            if !patterns.is_empty() {
                sets[index] = Some(
                    regex::RegexSetBuilder::new(patterns)
                        .size_limit(1024 * 1024)
                        .build()
                        .map_err(|error| {
                            anyhow::anyhow!("{}: {error}", LogLevel::ALL[index].as_str())
                        })?,
                );
            }
        }
        Ok(Self(sets))
    }

    pub(crate) fn accepts(&self, level: log::Level) -> bool {
        self.0[LogLevel::Any as usize].is_some()
            || self.0[LogLevel::from_record(level) as usize].is_some()
    }

    pub(crate) fn matches(&self, level: log::Level, message: &str) -> bool {
        [LogLevel::Any, LogLevel::from_record(level)]
            .iter()
            .any(|level| {
                self.0[*level as usize]
                    .as_ref()
                    .is_some_and(|set| set.is_match(message))
            })
    }
}

fn read_log_filters(section: &Section) -> anyhow::Result<Vec<LogFilter>> {
    section
        .all("log_filter")
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            let (level, pattern) = value.split_once(':').unwrap_or((value, ""));
            let level = LogLevel::ALL
                .into_iter()
                .find(|item| item.as_str() == level.trim())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "invalid {} log filter level in rule {}",
                        section.kind,
                        index + 1
                    )
                })?;
            Ok(LogFilter {
                level,
                pattern: pattern.to_owned(),
            })
        })
        .collect()
}

fn write_log_filters(section: &mut Section, filters: &[LogFilter]) {
    for filter in filters {
        section.set(
            "log_filter",
            format!("{}:{}", filter.level.as_str(), filter.pattern),
        );
    }
}

/// Telegram and the generic webhook are fully independent channels — each has its
/// own enable switch, credentials, and event selection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyConfig {
    /// Optional label identifying THIS server in notification messages, so several
    /// servers reporting to the same Telegram chat / webhook are distinguishable.
    /// Empty = omit. Set it here in `/etc/qeli/notify.ini` or on the panel's
    /// Notifications page.
    #[serde(default)]
    pub server_name: String,
    #[serde(default)]
    pub telegram_enabled: bool,
    #[serde(default)]
    pub telegram_token: String,
    #[serde(default)]
    pub telegram_chat_id: String,
    #[serde(default)]
    pub telegram_events: ChannelEvents,
    #[serde(default)]
    pub telegram_log_filters: Vec<LogFilter>,
    #[serde(default)]
    pub webhook_enabled: bool,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub webhook_events: ChannelEvents,
    #[serde(default)]
    pub webhook_log_filters: Vec<LogFilter>,
}

fn d_true() -> bool {
    true
}

impl ChannelEvents {
    fn read(&mut self, section: &Section) {
        self.on_server_start = section.bool_or("on_server_start", self.on_server_start);
        self.on_quota_breach = section.bool_or("on_quota_breach", self.on_quota_breach);
        self.on_access_revoked = section.bool_or("on_access_revoked", self.on_access_revoked);
        self.on_login_lockout = section.bool_or("on_login_lockout", self.on_login_lockout);
        self.on_auth_lockout = section.bool_or("on_auth_lockout", self.on_auth_lockout);
        self.on_restore = section.bool_or("on_restore", self.on_restore);
        self.on_client_connect = section.bool_or("on_client_connect", self.on_client_connect);
        self.on_client_disconnect =
            section.bool_or("on_client_disconnect", self.on_client_disconnect);
        self.on_worker_unavailable =
            section.bool_or("on_worker_unavailable", self.on_worker_unavailable);
        self.on_worker_recovered = section.bool_or("on_worker_recovered", self.on_worker_recovered);
    }
    fn write(&self, section: &mut Section) {
        section.set("on_server_start", self.on_server_start.to_string());
        section.set("on_quota_breach", self.on_quota_breach.to_string());
        // Preserve the old sidecar format until an operator opts into the new event.
        if self.on_access_revoked {
            section.set("on_access_revoked", "true");
        }
        section.set("on_login_lockout", self.on_login_lockout.to_string());
        section.set("on_auth_lockout", self.on_auth_lockout.to_string());
        section.set("on_restore", self.on_restore.to_string());
        section.set("on_client_connect", self.on_client_connect.to_string());
        section.set(
            "on_worker_unavailable",
            self.on_worker_unavailable.to_string(),
        );
        section.set("on_worker_recovered", self.on_worker_recovered.to_string());
        section.set(
            "on_client_disconnect",
            self.on_client_disconnect.to_string(),
        );
    }
}

impl NotifyConfig {
    pub fn from_ini(raw: &str) -> anyhow::Result<Self> {
        let config = Self::parse_ini(raw)?;
        config.validate_log_filters()?;
        Ok(config)
    }

    fn parse_ini(raw: &str) -> anyhow::Result<Self> {
        let doc = IniDoc::parse(raw)?;
        if doc.sections.is_empty() {
            anyhow::bail!("notification config requires an INI section");
        }
        let mut seen = std::collections::HashSet::new();
        let mut config = Self::default();
        for section in &doc.sections {
            if section.instance.is_some() || !seen.insert(section.kind.as_str()) {
                anyhow::bail!(
                    "invalid or duplicate notification section {}",
                    section.header()
                );
            }
            match section.kind.as_str() {
                "notify" => config.server_name = section.str_or("server_name", "").to_string(),
                "telegram" => {
                    config.telegram_enabled = section.bool_or("enabled", false);
                    config.telegram_token = section.str_or("token", "").to_string();
                    config.telegram_chat_id = section.str_or("chat_id", "").to_string();
                    config.telegram_events.read(section);
                    config.telegram_log_filters = read_log_filters(section)?;
                }
                "webhook" => {
                    config.webhook_enabled = section.bool_or("enabled", false);
                    config.webhook_url = section.str_or("url", "").to_string();
                    config.webhook_events.read(section);
                    config.webhook_log_filters = read_log_filters(section)?;
                }
                _ => anyhow::bail!("unknown notification section {}", section.header()),
            }
        }
        let unknown = doc.unread_keys();
        if !unknown.is_empty() {
            anyhow::bail!("unknown notification setting(s): {:?}", unknown);
        }
        let bad = doc.bad_values();
        if !bad.is_empty() {
            anyhow::bail!("invalid notification setting(s): {}", bad.join("; "));
        }
        Ok(config)
    }

    fn validate_log_filters(&self) -> anyhow::Result<()> {
        for (channel, filters) in [
            ("Telegram", &self.telegram_log_filters),
            ("Webhook", &self.webhook_log_filters),
        ] {
            LogMatcher::compile(filters)
                .map_err(|error| anyhow::anyhow!("Invalid {channel} log filters: {error}"))?;
        }
        Ok(())
    }

    pub fn to_ini_string(&self) -> anyhow::Result<String> {
        let mut doc = IniDoc::new();
        let mut general = Section::new("notify", None);
        general.set("server_name", &self.server_name);
        doc.push(general);
        let mut telegram = Section::new("telegram", None);
        telegram.set("enabled", self.telegram_enabled.to_string());
        telegram.set("token", &self.telegram_token);
        telegram.set("chat_id", &self.telegram_chat_id);
        self.telegram_events.write(&mut telegram);
        write_log_filters(&mut telegram, &self.telegram_log_filters);
        doc.push(telegram);
        let mut webhook = Section::new("webhook", None);
        webhook.set("enabled", self.webhook_enabled.to_string());
        webhook.set("url", &self.webhook_url);
        self.webhook_events.write(&mut webhook);
        write_log_filters(&mut webhook, &self.webhook_log_filters);
        doc.push(webhook);
        let raw = doc.to_string();
        if raw.len() as u64 > MAX_NOTIFY_INI_BYTES {
            anyhow::bail!("notification INI exceeds {MAX_NOTIFY_INI_BYTES} bytes");
        }
        if Self::from_ini(&raw)? != *self {
            anyhow::bail!("notification settings contain unsupported control characters");
        }
        Ok(raw)
    }
}

// On Unix the sidecar serializes writers (including other processes). Readers
// open an atomic snapshot and must not wait behind a contended writer.
#[cfg(not(unix))]
static IO_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Notification settings are small. Refuse oversized or non-regular INI files before
/// parsing, and do not silently replace an old JSON-only installation with defaults.
pub const MAX_NOTIFY_INI_BYTES: u64 = 64 * 1024;

fn load_path_unlocked(path: &Path) -> anyhow::Result<(NotifyConfig, String)> {
    match crate::config_source::load_bounded(path, MAX_NOTIFY_INI_BYTES) {
        Ok(snapshot) => {
            let (raw, trust) = snapshot.into_parts();
            // Outbound destinations and credentials are privileged configuration.
            // Never let a panel save upgrade the trust of attacker-writable bytes.
            #[cfg(unix)]
            trust
                .check()
                .map_err(|reason| anyhow::anyhow!("untrusted notification INI: {reason}"))?;
            #[cfg(not(unix))]
            let _ = trust;
            let config = NotifyConfig::parse_ini(&raw)?;
            Ok((config, raw))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let legacy = path.with_extension("json");
            if legacy.try_exists()? {
                anyhow::bail!(
                    "unsupported legacy notification config '{}'; convert it to INI before starting notifications",
                    legacy.display()
                );
            }
            Ok((NotifyConfig::default(), String::new()))
        }
        Err(error) => Err(error.into()),
    }
}

/// Return parsed settings and the exact INI bytes from one stable file snapshot.
pub fn load_path_with_raw(path: &Path) -> anyhow::Result<(NotifyConfig, String)> {
    let (config, raw) = load_editable_path_with_raw(path)?;
    config.validate_log_filters()?;
    Ok((config, raw))
}

/// Read trusted settings even when a log rule needs repair. Publication still
/// validates every rule, while runtime activates each channel's rules independently.
pub(crate) fn load_editable_path_with_raw(path: &Path) -> anyhow::Result<(NotifyConfig, String)> {
    #[cfg(not(unix))]
    let _guard = IO_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    load_path_unlocked(path)
}

pub fn load_path(path: &Path) -> anyhow::Result<NotifyConfig> {
    load_path_with_raw(path).map(|(config, _)| config)
}

fn bounded_ini(config: &NotifyConfig) -> anyhow::Result<String> {
    let raw = config.to_ini_string()?;
    anyhow::ensure!(
        raw.len() as u64 <= MAX_NOTIFY_INI_BYTES,
        "notification INI is {} bytes; maximum is {MAX_NOTIFY_INI_BYTES}",
        raw.len()
    );
    Ok(raw)
}

pub fn save_path(path: &Path, config: &NotifyConfig) -> anyhow::Result<()> {
    let raw = bounded_ini(config)?;
    #[cfg(not(unix))]
    let _guard = IO_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    #[cfg(unix)]
    let _file_lock = crate::util::FileLock::acquire_timeout(path, crate::util::STATE_LOCK_TIMEOUT)?;
    crate::util::write_atomic_private(path, raw.as_bytes())
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConditionalSave {
    Saved(String),
    Conflict(String),
}

/// Serialize panel writers and compare exact bytes again immediately before publication.
/// A non-cooperating external editor can still race the final rename.
pub fn save_path_if_unchanged(
    path: &Path,
    config: &NotifyConfig,
    checked_raw: &str,
) -> anyhow::Result<ConditionalSave> {
    save_checked(path, config, checked_raw, crate::util::STATE_LOCK_TIMEOUT)
}

fn save_checked(
    path: &Path,
    config: &NotifyConfig,
    checked_raw: &str,
    _timeout: std::time::Duration,
) -> anyhow::Result<ConditionalSave> {
    let raw = bounded_ini(config)?;
    #[cfg(not(unix))]
    let _guard = IO_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    #[cfg(unix)]
    let _file_lock = crate::util::FileLock::acquire_timeout(path, _timeout)?;
    let (_, current_raw) = load_path_unlocked(path)?;
    if current_raw != checked_raw {
        return Ok(ConditionalSave::Conflict(current_raw));
    }
    crate::util::write_atomic_private(path, raw.as_bytes())?;
    Ok(ConditionalSave::Saved(raw))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> NotifyConfig {
        NotifyConfig {
            server_name: " \"edge\"; # ".into(),
            telegram_enabled: true,
            telegram_token: "\tfixture-token\t".into(),
            telegram_chat_id: "-100123".into(),
            telegram_events: ChannelEvents {
                on_client_connect: true,
                on_auth_lockout: false,
                ..Default::default()
            },
            webhook_enabled: true,
            webhook_url: "https://fixture.invalid/path?a=b#test".into(),
            webhook_events: ChannelEvents {
                on_restore: false,
                ..Default::default()
            },
            ..Default::default()
        }
    }
    fn directory(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("qeli-notify-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    #[test]
    fn access_revocation_is_opt_in_and_legacy_sidecars_keep_working() {
        let mut config = NotifyConfig::from_ini("[telegram]\nenabled=false\n").unwrap();
        assert!(!config.telegram_events.on_access_revoked);
        assert!(!config
            .to_ini_string()
            .unwrap()
            .contains("on_access_revoked"));
        config.telegram_events.on_access_revoked = true;
        let raw = config.to_ini_string().unwrap();
        assert!(raw.contains("on_access_revoked"));
        assert_eq!(NotifyConfig::from_ini(&raw).unwrap(), config);
    }

    #[test]
    fn log_filters_roundtrip_and_match_exact_levels_or_any() {
        let raw = r#"[telegram]
log_filter = "warn:(?i)reconnect\s+needed"
log_filter = error:
[webhook]
log_filter = "any:^client #[0-9]+:"
"#;
        let config = NotifyConfig::from_ini(raw).unwrap();
        assert_eq!(
            NotifyConfig::from_ini(&config.to_ini_string().unwrap()).unwrap(),
            config
        );
        let telegram = LogMatcher::compile(&config.telegram_log_filters).unwrap();
        let webhook = LogMatcher::compile(&config.webhook_log_filters).unwrap();
        assert!(telegram.matches(log::Level::Warn, "Reconnect needed"));
        assert!(!telegram.matches(log::Level::Info, "Reconnect needed"));
        assert!(telegram.matches(log::Level::Error, "anything"));
        assert!(webhook.matches(log::Level::Info, "client #123: ready"));
        assert!(!webhook.matches(log::Level::Error, "anything"));
        assert!(NotifyConfig::from_ini("[webhook]\nlog_filter=warn:[")
            .unwrap_err()
            .to_string()
            .contains("Invalid Webhook log filters"));
    }

    #[test]
    fn trusted_invalid_regex_is_repairable_without_losing_event_settings() {
        let dir = directory("invalid-regex");
        let path = dir.join("notify.ini");
        let initial =
            "[telegram]\nenabled=true\nchat_id=123\n[webhook]\nenabled=true\nlog_filter=warn:[\n";
        std::fs::write(&path, initial).unwrap();
        assert!(load_path(&path).is_err());
        let (mut editable, raw) = load_editable_path_with_raw(&path).unwrap();
        assert!(editable.telegram_enabled && editable.webhook_enabled);
        assert!(
            editable.telegram_events.on_auth_lockout && editable.webhook_events.on_quota_breach
        );
        assert!(LogMatcher::compile(&editable.webhook_log_filters).is_err());
        assert!(save_path_if_unchanged(&path, &editable, &raw).is_err());
        editable.webhook_log_filters.clear();
        assert!(matches!(
            save_path_if_unchanged(&path, &editable, &raw).unwrap(),
            ConditionalSave::Saved(_)
        ));
        assert_eq!(load_path(&path).unwrap(), editable);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn settings_and_secrets_survive_ini_roundtrip() {
        let config = fixture();
        let raw = config.to_ini_string().unwrap();
        assert_eq!(NotifyConfig::from_ini(&raw).unwrap(), config);
        assert!(raw.starts_with("[notify]"));
        assert!(NotifyConfig {
            server_name: "line\nbreak".into(),
            ..config
        }
        .to_ini_string()
        .is_err());
    }
    #[test]
    fn ambiguous_notification_settings_are_rejected() {
        for raw in [
            "",
            "[telegram]\nenabled=maybe",
            "[telegram]\nenabled=true\nenabled=false",
            "[telegram]\n[ telegram ]",
            "[telegram]\ntkoen=x",
            "[other]",
            "[webhook:named]\nenabled=true",
        ] {
            assert!(NotifyConfig::from_ini(raw).is_err(), "{raw:?}");
        }
        assert!(
            NotifyConfig::from_ini("[telegram]\nenabled=ON")
                .unwrap()
                .telegram_enabled
        );
    }
    #[test]
    fn ini_only_loader_refuses_legacy_file_without_rewriting_it() {
        let dir = directory("ini-only");
        let ini = dir.join("notify.ini");
        let old = dir.join("notify.json");
        std::fs::write(&old, b"legacy secret").unwrap();
        let error = load_path(&ini).unwrap_err().to_string();
        assert!(
            error.contains("unsupported legacy notification config"),
            "{error}"
        );
        assert!(!ini.exists());
        assert_eq!(std::fs::read(&old).unwrap(), b"legacy secret");

        let config = fixture();
        save_path(&ini, &config).unwrap();
        assert_eq!(load_path(&ini).unwrap(), config);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&ini).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_file(&ini).unwrap();
        std::fs::remove_file(&old).unwrap();
        assert_eq!(load_path(&ini).unwrap(), NotifyConfig::default());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn untrusted_sidecar_cannot_send_or_be_authorized_by_panel_save() {
        use std::os::unix::{fs::symlink, fs::PermissionsExt};
        let dir = directory("trust");
        let ini = dir.join("notify.ini");
        let cfg = fixture();
        let raw = cfg.to_ini_string().unwrap();
        std::fs::write(&ini, &raw).unwrap();
        std::fs::set_permissions(&ini, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(load_path(&ini)
            .unwrap_err()
            .to_string()
            .contains("untrusted"));
        assert!(save_path_if_unchanged(&ini, &cfg, &raw).is_err());
        assert_eq!(std::fs::read_to_string(&ini).unwrap(), raw);
        assert_eq!(
            std::fs::metadata(&ini).unwrap().permissions().mode() & 0o777,
            0o666
        );
        std::fs::set_permissions(&ini, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load_path(&ini).unwrap(), cfg);
        let link = dir.join("linked.ini");
        symlink(&ini, &link).unwrap();
        assert!(load_path(&link)
            .unwrap_err()
            .to_string()
            .contains("symlink"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn notify_lock_timeout_preserves_revision_and_allows_retry() {
        let dir = directory("timeout");
        let ini = dir.join("notify.ini");
        let mut config = fixture();
        save_path(&ini, &config).unwrap();
        let raw = std::fs::read_to_string(&ini).unwrap();
        config.server_name = "new".into();
        let owner = crate::util::FileLock::acquire(&ini).unwrap();
        let err =
            save_checked(&ini, &config, &raw, std::time::Duration::from_millis(25)).unwrap_err();
        assert!(err.is::<crate::util::FileLockTimeout>());
        assert_eq!(load_path_with_raw(&ini).unwrap().1, raw);
        drop(owner);
        assert!(matches!(
            save_path_if_unchanged(&ini, &config, &raw).unwrap(),
            ConditionalSave::Saved(_)
        ));
        assert_eq!(load_path(&ini).unwrap().server_name, "new");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn conditional_save_rejects_stale_tab_and_manual_ini_edit() {
        let dir = directory("revision");
        let ini = dir.join("notify.ini");
        let (mut config, initial_raw) = load_path_with_raw(&ini).unwrap();
        assert!(initial_raw.is_empty());
        config.server_name = "first".into();
        let saved_raw = match save_path_if_unchanged(&ini, &config, &initial_raw).unwrap() {
            ConditionalSave::Saved(raw) => raw,
            other => panic!("unexpected result: {other:?}"),
        };
        assert_eq!(std::fs::read_to_string(&ini).unwrap(), saved_raw);

        config.server_name = "stale".into();
        assert_eq!(
            save_path_if_unchanged(&ini, &config, &initial_raw).unwrap(),
            ConditionalSave::Conflict(saved_raw.clone())
        );
        assert_eq!(std::fs::read_to_string(&ini).unwrap(), saved_raw);

        let edited_raw = format!("# manual edit\n{saved_raw}");
        std::fs::write(&ini, &edited_raw).unwrap();
        assert_eq!(
            save_path_if_unchanged(&ini, &config, &saved_raw).unwrap(),
            ConditionalSave::Conflict(edited_raw.clone())
        );
        assert_eq!(std::fs::read_to_string(&ini).unwrap(), edited_raw);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn invalid_or_oversized_ini_is_rejected_without_overwriting() {
        let dir = directory("bounded");
        let ini = dir.join("notify.ini");
        std::fs::write(&ini, "[telegram]\nenabled=bad").unwrap();
        assert!(load_path(&ini).is_err());

        std::fs::write(&ini, "#".repeat(MAX_NOTIFY_INI_BYTES as usize + 1)).unwrap();
        let error = load_path(&ini).unwrap_err().to_string();
        assert!(error.contains("maximum is 65536"), "{error}");
        let oversized = NotifyConfig {
            server_name: "x".repeat(MAX_NOTIFY_INI_BYTES as usize),
            ..Default::default()
        };
        assert!(save_path(&ini, &oversized).is_err());
        assert_eq!(
            std::fs::metadata(&ini).unwrap().len(),
            MAX_NOTIFY_INI_BYTES + 1
        );

        std::fs::remove_file(&ini).unwrap();
        std::fs::create_dir(&ini).unwrap();
        assert!(load_path(&ini).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
