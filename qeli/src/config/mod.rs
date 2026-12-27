pub mod server;
// Config data definitions + qeli:// link helpers: several fields/methods are
// declarative API surface or used only by tests / the Android port.
#[allow(dead_code)]
pub mod client;
pub mod format;
#[cfg(feature = "server")]
pub mod notify;
mod server_ini;
#[allow(dead_code)]
pub mod share;
pub mod users;

use serde::{Deserialize, Serialize};

/// Validate a stored verifier before config admission or a live auth swap.
/// A malformed PHC string would leave an enabled panel permanently unloggable.
pub fn validate_argon2_hash(hash: &str) -> Result<(), String> {
    if !hash.starts_with("$argon2id$")
        && !hash.starts_with("$argon2i$")
        && !hash.starts_with("$argon2d$")
    {
        return Err("password_hash must be an Argon2 PHC string ($argon2id$…)".into());
    }
    argon2::PasswordHash::new(hash)
        .map(|_| ())
        .map_err(|e| format!("invalid Argon2 hash: {}", e))
}

/// Parse a server config. The one and only on-disk format is flat INI
/// (`[server]` / `[auth]` / `[web]` / `[logging]` singletons + `[profile:<name>]` sections);
/// see [`server::ServerConfig::from_ini`].
pub fn parse_server_config(s: &str) -> anyhow::Result<server::ServerConfig> {
    let (config, findings) = parse_server_config_reporting(s)?;
    if !findings.is_empty() {
        anyhow::bail!("invalid server config:\n  {}", findings.join("\n  "));
    }
    Ok(config)
}

/// Decode internal panel form data with strict field checking at this API boundary.
/// Persisted and imported configuration remains INI; shared wire deserializers keep
/// their forward-compatible handling of extensions.
pub fn decode_server_form(value: serde_json::Value) -> Result<server::ServerConfig, String> {
    let mut unknown = Vec::new();
    let config = serde_ignored::deserialize(value, |path| unknown.push(path.to_string()))
        .map_err(|error| format!("invalid form data: {error}"))?;
    if !unknown.is_empty() {
        return Err(format!(
            "unknown configuration field(s): {}",
            unknown.join(", ")
        ));
    }
    Ok(config)
}

/// Known platform/lifecycle keys that the Rust connection parser deliberately does not own.
/// They are not typos: GUI editors preserve them and the relevant platform adapter applies
/// them. Reporting them as unknown would train operators to ignore a real misspelling report.
pub const GUI_ONLY_CLIENT_KEYS: &[&str] = &[
    "dev_node",
    "windows_disable_sharing",
    "windows_persistent_adapter",
    "metric",
    "persist_tun",
    "route_file",
    // Platform-owned, and the mirror image of the GUI ports' own allowlists: GUI clients
    // WRITE these into a shared profile, so `check-config --client` must accept them even
    // though the headless Rust client does not classify OS processes. `allow_lan` is mobile;
    // `apps`/`apps_mode` are implemented by Android and the Windows/macOS platform adapters.
    // (Audit 2026-08-02, §2.)
    "allow_lan",
    "apps",
    "apps_mode",
    // Display metadata remains outside the Rust connection attempt; reconnect is parsed there.
    // Transport-owned timeout/padding/heartbeat/shaping keys used to be listed here too; the
    // shared core now parses and applies them, so exempting them would hide parser drift.
    "name",
];

/// Keys that USED to exist. A config carrying one is stale rather than misspelled, and the
/// distinction matters in the message the operator sees.
pub const RETIRED_KEYS: &[&str] = &[
    "password_hash", // [auth] only — web/user password_hash are real
    "token_ttl_secs",
    "obf.cipher",
    "obf.tls.server_names",
    "obf.tls.session_id",
    "obf.tls.supported_groups",
    "obf.tls.key_share_entropy_bytes",
    "obf.http2_masking.enabled",
    "obf.http2_masking.ratio",
    "obf.traffic_normalization.randomize_sequence",
    "obf.anti_fingerprinting.rotate_ciphers_every",
    "obf.quic.cid_length",
    "obf.quic.version",
    "pool.lease_time_secs",
    "perf.tun.write_buffer_size",
    "perf.tun.read_timeout_ms",
    "perf.tun.max_pending_packets",
    "perf.connection.rate_limit_packets_per_sec",
];

/// GUI-owned keys are valid only in the flat client `[qeli]` section. Matching the name
/// alone would hide a misspelling or misplaced no-op setting in any other section.
pub fn is_gui_only_client_key(section: &str, key: &str) -> bool {
    section == "[qeli]" && GUI_ONLY_CLIENT_KEYS.contains(&key)
}

/// Retired keys remain recognised only where the old setting actually lived. In particular,
/// `password_hash` is still security-critical under `[web]` and `[user:*]`, so a same-named
/// unread key elsewhere must never be waved through as harmless legacy configuration.
pub fn is_retired_key(section: &str, key: &str) -> bool {
    match key {
        "password_hash" | "token_ttl_secs" => section == "[auth]",
        key if RETIRED_KEYS.contains(&key) => {
            section == "[qeli]" || (section.starts_with("[profile:") && section.ends_with(']'))
        }
        _ => false,
    }
}

/// Key NAMES nobody read — i.e. typos — with the two known-benign classes filtered out.
///
/// `unread_keys` is the only thing that can catch a misspelled key name: a wrong name is not a
/// parse error, it simply never reaches an accessor, and the field keeps its default. For
/// `kill_swtich = true` that means the kill switch is OFF and nothing says so.
pub fn unknown_keys(doc: &format::IniDoc, client: bool) -> Vec<String> {
    doc.unread_keys()
        .into_iter()
        // The exemption is SECTION-SCOPED. These names are `[qeli]` keys; the same name under
        // another header is read by nobody, so exempting it there would wave through a setting
        // that does not work — `[logging] reconnect = false` looks accepted and does nothing.
        // The list grew to 22 names, which is 22 more chances for that to happen quietly.
        //
        // `header()` returns the BRACKETED form (`[qeli]`), which is what the message below
        // wants; comparing it against a bare "qeli" silently matched nothing and turned the
        // exemption off entirely, so every desktop profile went back to reporting 22
        // misspellings. Compared in the shape it actually has.
        .filter(|(section, key)| !(client && is_gui_only_client_key(section, key)))
        .filter(|(section, key)| !is_retired_key(section, key))
        .map(|(section, k)| {
            if section.is_empty() {
                k.to_string()
            } else {
                // Already bracketed — wrapping it again printed `[[qeli]] reconnect`.
                format!("{section} {k}")
            }
        })
        .collect()
}

/// Parse a server config and collect malformed values, duplicate scalar/map keys
/// and unknown keys. Startup, reload and panel validation reject non-empty findings;
/// diagnostic callers can display all findings together. Section-shape errors are
/// returned directly. Findings belong to this document, never to shared global state.
pub fn parse_server_config_reporting(
    s: &str,
) -> anyhow::Result<(server::ServerConfig, Vec<String>)> {
    let doc = format::IniDoc::parse(s)?;
    let cfg = server::ServerConfig::from_ini(&doc)?;
    let mut findings = doc.bad_values();
    // Report unknown names as well as invalid values: an unread setting otherwise
    // retains its default and can disappear on the next serialized save.
    let unknown = unknown_keys(&doc, false);
    if !unknown.is_empty() {
        findings.push(format!(
            "unknown key(s), likely misspelled — nothing reads these, so the setting they were \
             meant to change is at its default: {}",
            unknown.join(", ")
        ));
    }
    Ok((cfg, findings))
}

/// Parse a client config and reject unknown keys and malformed values.
pub fn parse_client_config_strict(s: &str) -> anyhow::Result<client::ClientConfig> {
    editor::parse_runtime(s)
}

/// Parse a client config. The one and only format is flat INI with a `[qeli]`
/// section; see [`client::ClientConfig::from_ini`].
pub fn parse_client_config(s: &str) -> anyhow::Result<client::ClientConfig> {
    editor::parse_runtime(s)
}

/// Upsert `key = value` pairs inside a singleton `[section]` of a flat-INI
/// config, **preserving comments, blank lines and every other line** verbatim.
///
/// This is the comment-preserving counterpart to a full struct re-serialization
/// (`ServerConfig::to_ini_string`, which strips comments): use it for surgical
/// edits of a handful of keys on a hand-written, comment-heavy config — the
/// `qeli set-web-password` CLI (`[web]`) and the panel's brute-force settings
/// editor (`[auth]`) both go through here.
///
/// Rules: an active (non-comment) assignment line for a key is replaced in place;
/// keys not found in the section are appended to the end of it; if the section is
/// absent entirely, it is created at the end of the file. A trailing newline is
/// preserved iff the input had one. Pure `std` (string only), so it is unit-tested
/// on every platform.
pub fn set_section_keys(original: &str, section: &str, updates: &[(&str, String)]) -> String {
    let header = format!("[{}]", section);
    // Client sections/keys are case-insensitive in the shared document service.
    // Keep the server INI's existing case-sensitive contract for all other sections.
    let client_section = section == "qeli";

    // Does `line_trimmed` start an active `key = ...` / `key=...` assignment?
    // Comment lines (`#` / `;`) never match, so a commented-out key is left alone.
    fn is_active_key(line_trimmed: &str, key: &str, client_section: bool) -> bool {
        if line_trimmed.starts_with('#') || line_trimmed.starts_with(';') {
            return false;
        }
        line_trimmed.split_once('=').is_some_and(|(name, _)| {
            if client_section {
                name.trim_end().eq_ignore_ascii_case(key)
            } else {
                name.trim_end() == key
            }
        })
    }

    let mut out: Vec<String> = Vec::new();
    let mut in_section = false;
    let mut section_seen = false;
    let mut written: Vec<String> = Vec::new();

    for line in original.lines() {
        let t = if client_section {
            line.trim_start_matches(['\u{feff}', ' ', '\t'])
                .trim_start()
        } else {
            line.trim_start()
        };
        let is_header = t.starts_with('[') && t.trim_end().ends_with(']');
        if is_header {
            // Leaving the target section: emit any keys we haven't placed yet.
            if in_section {
                for u in updates {
                    if !written.iter().any(|w| w == u.0) {
                        out.push(format!("{} = {}", u.0, format::quote_if_needed(&u.1)));
                    }
                }
            }
            in_section = format::IniDoc::parse(t)
                .ok()
                .and_then(|doc| doc.sections.into_iter().next())
                .is_some_and(|sec| {
                    (if client_section {
                        sec.kind.eq_ignore_ascii_case(section)
                    } else {
                        sec.kind == section
                    }) && sec.instance.is_none()
                });
            if in_section {
                section_seen = true;
                written.clear();
            }
            out.push(line.to_string());
            continue;
        }
        if in_section {
            let mut replaced = false;
            for u in updates {
                if !written.iter().any(|w| w == u.0) && is_active_key(t, u.0, client_section) {
                    out.push(format!("{} = {}", u.0, format::quote_if_needed(&u.1)));
                    written.push(u.0.to_string());
                    replaced = true;
                    break;
                }
            }
            if replaced {
                continue;
            }
        }
        out.push(line.to_string());
    }

    // The target section was the final one: flush any remaining keys at EOF.
    if in_section {
        for u in updates {
            if !written.iter().any(|w| w == u.0) {
                out.push(format!("{} = {}", u.0, format::quote_if_needed(&u.1)));
            }
        }
    }
    // No such section anywhere: append a fresh one.
    if !section_seen {
        out.push(String::new());
        out.push(header);
        for u in updates {
            out.push(format!("{} = {}", u.0, format::quote_if_needed(&u.1)));
        }
    }

    let mut s = out.join("\n");
    if original.ends_with('\n') {
        s.push('\n');
    }
    s
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct LoggingConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    pub file: Option<String>,
    #[serde(default = "default_log_format")]
    pub format: String,
    /// Shape of the timestamp prefix: `datetime` (local, default) | `rfc3339` (UTC) |
    /// `time` (local, no date) | `epoch` | `none` (platform already stamps the line).
    /// See [`crate::util::log_timestamp`].
    #[serde(default = "default_log_time_format")]
    pub time_format: String,
}

/// Largest random padding accepted in one authenticated record.
pub const MAX_PADDING_BYTES: u16 = 1_400;

/// Obfuscation parameters the server pushes to the client at handshake time, so
/// the client no longer has to carry (and keep in sync) these in its own config.
/// Only the params used in the post-auth data phase are pushed — the wire `mode`,
/// `obfs_key`, `cipher` and QUIC masking are needed *before* auth to wrap the
/// handshake itself and therefore stay in the client link/config.

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct PushedObf {
    #[serde(default)]
    pub padding: PaddingConfig,
    #[serde(default)]
    pub heartbeat: HeartbeatConfig,
    #[serde(default)]
    pub traffic_normalization: TrafficNormalizationConfig,
    #[serde(default)]
    pub traffic_shaping: TrafficShapingConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recordizer: Option<RecordizerConfig>,
    /// Authenticated profile opt-in for grouping ready legacy TCP records.
    /// Omitted for ineligible profiles or when the server opts out locally.
    #[serde(default, skip_serializing_if = "omit_false")]
    pub tcp_legacy_socket_batch: bool,
    /// Authenticated opt-in for grouping ready opportunistic mux records on TCP.
    #[serde(default, skip_serializing_if = "omit_false")]
    pub tcp_recordizer_socket_batch: bool,
}

fn omit_false(value: &bool) -> bool {
    !value
}

impl PushedObf {
    /// Validate the authenticated post-authentication data-plane contract before either
    /// peer applies it. Keeping this on the wire type prevents the server profile checker
    /// and the client AuthOK parser from silently accepting different value domains.
    pub fn validate(&self, label: &str) -> anyhow::Result<()> {
        let padding = &self.padding;
        // Disabled tuning still crosses AuthOK/service JSON. Nonfinite floats become
        // null on serialization and cannot deserialize back into f64.
        if !padding.probability.is_finite() {
            anyhow::bail!("{label}.padding.probability must be finite even when disabled");
        }
        if padding.enabled {
            if padding.min_bytes > padding.max_bytes {
                anyhow::bail!("{label}.padding.min_bytes must be <= max_bytes");
            }
            if padding.max_bytes > MAX_PADDING_BYTES {
                anyhow::bail!("{label}.padding.max_bytes must be <= {MAX_PADDING_BYTES}");
            }
            if !(padding.probability.is_finite() && (0.0..=1.0).contains(&padding.probability)) {
                anyhow::bail!("{label}.padding.probability must be in 0.0..=1.0");
            }
        }

        let heartbeat = &self.heartbeat;
        if heartbeat.enabled {
            if heartbeat.interval_ms == 0 {
                anyhow::bail!("{label}.heartbeat.interval_ms must be > 0 when enabled");
            }
            if heartbeat.jitter_ms >= heartbeat.interval_ms {
                anyhow::bail!("{label}.heartbeat.jitter_ms must be smaller than interval_ms");
            }
            let maximum = crate::protocol::packet::MAX_TUNNEL_MTU.saturating_sub(32);
            if usize::from(heartbeat.data_size_bytes) > maximum {
                anyhow::bail!("{label}.heartbeat.data_size_bytes must be <= {maximum}");
            }
        }

        let normalization = &self.traffic_normalization;
        if normalization.enabled
            && (normalization.round_sizes.is_empty()
                || normalization.round_sizes.contains(&0)
                || normalization
                    .round_sizes
                    .iter()
                    .any(|size| usize::from(*size) > crate::protocol::packet::MAX_TUNNEL_MTU))
        {
            anyhow::bail!(
                "{label}.traffic_normalization.round_sizes must be non-empty and each value must be in 1..={}",
                crate::protocol::packet::MAX_TUNNEL_MTU
            );
        }
        if normalization.enabled
            && normalization
                .round_sizes
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            anyhow::bail!("{label}.traffic_normalization.round_sizes must be strictly increasing");
        }

        self.traffic_shaping
            .validate(&format!("{label}.traffic_shaping"))?;

        if let Some(recordizer) = &self.recordizer {
            recordizer.validate(&format!("{label}.recordizer"))?;
        }
        Ok(())
    }
}

/// Transport-independent post-auth packet-to-record morphology. The server owns
/// these values and pushes them only after both peers negotiate PACKET_MUX_V1.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct RecordizerConfig {
    /// `off` keeps the legacy format, `prefer` negotiates when possible, and
    /// `required` rejects a peer that cannot negotiate it.
    #[serde(default = "default_recordizer_policy")]
    pub policy: String,
    #[serde(default)]
    pub batch: RecordizerBatchConfig,
    #[serde(default)]
    pub record: RecordizerRecordConfig,
    #[serde(default)]
    pub fragment: RecordizerFragmentConfig,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct RecordizerBatchConfig {
    /// `timed` retains morphology delays; `opportunistic` batches ready input only.
    #[serde(default = "default_recordizer_batch_mode")]
    pub mode: String,
    #[serde(default = "default_recordizer_delay_min")]
    pub delay_min_ms: u64,
    #[serde(default = "default_recordizer_delay_max")]
    pub delay_max_ms: u64,
    #[serde(default = "default_recordizer_max_packets")]
    pub max_packets: u16,
    #[serde(default = "default_recordizer_queue_bytes")]
    pub max_queue_bytes: u32,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct RecordizerRecordConfig {
    /// Zero selects the largest safe plaintext for the active carrier/path.
    #[serde(default)]
    pub max_payload_bytes: u16,
    #[serde(default = "default_recordizer_small_min_ratio")]
    pub small_min_ratio: f64,
    #[serde(default = "default_recordizer_small_max_ratio")]
    pub small_max_ratio: f64,
    #[serde(default = "default_recordizer_full_probability")]
    pub full_probability: f64,
    /// Preserve automatic UDP sizing across panel saves. An explicit probability,
    /// even the default value, pins the policy. Older JSON has no automatic flag.
    #[serde(default)]
    pub full_probability_auto: bool,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct RecordizerFragmentConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_recordizer_reassembly_timeout")]
    pub reassembly_timeout_ms: u64,
    #[serde(default = "default_recordizer_max_inflight")]
    pub max_inflight_packets: u16,
    #[serde(default = "default_recordizer_reassembly_bytes")]
    pub max_reassembly_bytes: u32,
    #[serde(default = "default_recordizer_max_fragments")]
    pub max_fragments_per_packet: u16,
}

impl Default for RecordizerConfig {
    fn default() -> Self {
        Self {
            policy: default_recordizer_policy(),
            batch: RecordizerBatchConfig::default(),
            record: RecordizerRecordConfig::default(),
            fragment: RecordizerFragmentConfig::default(),
        }
    }
}

impl Default for RecordizerBatchConfig {
    fn default() -> Self {
        Self {
            mode: default_recordizer_batch_mode(),
            delay_min_ms: default_recordizer_delay_min(),
            delay_max_ms: default_recordizer_delay_max(),
            max_packets: default_recordizer_max_packets(),
            max_queue_bytes: default_recordizer_queue_bytes(),
        }
    }
}

impl RecordizerRecordConfig {
    pub(crate) fn adaptive_udp(&self) -> bool {
        self.full_probability_auto && self.full_probability == default_recordizer_full_probability()
    }
}

impl Default for RecordizerRecordConfig {
    fn default() -> Self {
        Self {
            max_payload_bytes: 0,
            small_min_ratio: default_recordizer_small_min_ratio(),
            small_max_ratio: default_recordizer_small_max_ratio(),
            full_probability: default_recordizer_full_probability(),
            full_probability_auto: true,
        }
    }
}

impl Default for RecordizerFragmentConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            reassembly_timeout_ms: default_recordizer_reassembly_timeout(),
            max_inflight_packets: default_recordizer_max_inflight(),
            max_reassembly_bytes: default_recordizer_reassembly_bytes(),
            max_fragments_per_packet: default_recordizer_max_fragments(),
        }
    }
}

impl RecordizerConfig {
    pub(crate) fn adaptive_udp(&self) -> bool {
        self.record.adaptive_udp() && self.fragment.enabled && self.batch.mode == "opportunistic"
    }

    pub fn is_off(&self) -> bool {
        self.policy.eq_ignore_ascii_case("off")
    }

    pub fn is_required(&self) -> bool {
        self.policy.eq_ignore_ascii_case("required")
    }

    pub fn validate(&self, label: &str) -> anyhow::Result<()> {
        if !matches!(
            self.policy.to_ascii_lowercase().as_str(),
            "off" | "prefer" | "required"
        ) {
            anyhow::bail!("{label}.policy must be off, prefer or required");
        }
        // `policy = off` selects the legacy packet-per-record path. Keep the dormant
        // tuning losslessly in the config so an operator can switch back later, but do
        // not let values hidden by every editor block an unrelated save/startup.
        if !self.record.small_min_ratio.is_finite()
            || !self.record.small_max_ratio.is_finite()
            || !self.record.full_probability.is_finite()
        {
            anyhow::bail!("{label}.record ratios and probability must be finite even when off");
        }
        if self.is_off() {
            return Ok(());
        }
        if !matches!(self.batch.mode.as_str(), "timed" | "opportunistic") {
            anyhow::bail!("{label}.batch.mode must be timed or opportunistic");
        }
        if self.batch.delay_min_ms > self.batch.delay_max_ms {
            anyhow::bail!("{label}.batch.delay_min_ms must be <= delay_max_ms");
        }
        if self.batch.max_packets == 0 {
            anyhow::bail!("{label}.batch.max_packets must be > 0");
        }
        if self.batch.max_queue_bytes < 64 || self.batch.max_queue_bytes > 4 * 1024 * 1024 {
            anyhow::bail!("{label}.batch.max_queue_bytes must be in 64..=4194304");
        }
        if self.record.max_payload_bytes != 0
            && (usize::from(self.record.max_payload_bytes) < 64
                || usize::from(self.record.max_payload_bytes)
                    > crate::protocol::packet::MAX_TUNNEL_MTU)
        {
            anyhow::bail!(
                "{label}.record.max_payload_bytes must be 0 (auto) or 64..={}",
                crate::protocol::packet::MAX_TUNNEL_MTU
            );
        }
        let ratios_ok = self.record.small_min_ratio.is_finite()
            && self.record.small_max_ratio.is_finite()
            && self.record.small_min_ratio > 0.0
            && self.record.small_min_ratio <= self.record.small_max_ratio
            && self.record.small_max_ratio <= 1.0;
        if !ratios_ok {
            anyhow::bail!("{label}.record small ratios must satisfy 0 < min <= max <= 1");
        }
        if !(self.record.full_probability.is_finite()
            && (0.0..=1.0).contains(&self.record.full_probability))
        {
            anyhow::bail!("{label}.record.full_probability must be in 0.0..=1.0");
        }
        if self.fragment.reassembly_timeout_ms == 0
            || self.fragment.max_inflight_packets == 0
            || self.fragment.max_reassembly_bytes < 64
            || self.fragment.max_fragments_per_packet == 0
        {
            anyhow::bail!("{label}.fragment timeout and resource limits must be positive");
        }
        Ok(())
    }
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct PaddingConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_padding_min")]
    pub min_bytes: u16,
    #[serde(default = "default_padding_max")]
    pub max_bytes: u16,
    #[serde(default = "default_true")]
    pub randomize: bool,
    #[serde(default = "default_one")]
    pub probability: f64,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct FragmentationConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_frag_min")]
    pub min_chunk_size: u16,
    #[serde(default = "default_frag_max")]
    pub max_chunk_size: u16,
    #[serde(default = "default_frag_max_per_packet")]
    pub max_fragments_per_packet: u16,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct HeartbeatConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_heartbeat_interval")]
    pub interval_ms: u64,
    #[serde(default = "default_heartbeat_data_size")]
    pub data_size_bytes: u16,
    #[serde(default = "default_heartbeat_jitter")]
    pub jitter_ms: u64,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct TrafficNormalizationConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,
    #[serde(default = "default_round_sizes")]
    pub round_sizes: Vec<u16>,
}

/// Flow-shaping (DPI-AUDIT 6.1/6.2): when enabled, an idle tunnel emits cover
/// traffic at exponentially-distributed (non-periodic) gaps instead of a fixed
/// heartbeat, so the link looks like interactive browsing think-time rather than
/// either dead air or a metronome beacon. Cover packets are empty-payload
/// encrypted records (the peer drops them like a heartbeat) — not wire-breaking.
/// Off by default; costs only idle bandwidth, capped by `budget_bytes_per_sec`.
/// Real packets are never delayed (Phase 1 = zero added latency). Pushed to the
/// client like padding/heartbeat so both ends shape consistently.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct TrafficShapingConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,
    /// Mean of the exponential idle inter-cover gap (ms).
    #[serde(default = "default_shaping_gap_mean")]
    pub idle_gap_mean_ms: u64,
    #[serde(default = "default_shaping_gap_min")]
    pub idle_gap_min_ms: u64,
    #[serde(default = "default_shaping_gap_max")]
    pub idle_gap_max_ms: u64,
    /// Positive cover-traffic ceiling (bytes/sec) while shaping is enabled.
    #[serde(default = "default_shaping_budget")]
    pub budget_bytes_per_sec: u32,
    #[serde(default = "default_shaping_min_size")]
    pub min_size: u16,
    #[serde(default = "default_shaping_max_size")]
    pub max_size: u16,
    /// STEALTH mode (opt-in, trades throughput for DPI passability; DPI-AUDIT 6.1
    /// "download shape"). When on (requires `enabled`), the data plane is rate-capped
    /// to `stealth_rate_mbps` AND cover runs UNDER LOAD (not just idle) — the small
    /// cover packets mix into the rate-capped full-MTU stream, breaking both the
    /// "100% full-MTU" size tell and the constant-rate timing tell, without any
    /// wire-format change (cover = the same empty records all peers already drop).
    #[serde(default = "default_false")]
    pub stealth: bool,
    /// Data-plane rate cap (Mbps) applied in stealth mode. Browsing-ish; the lower
    /// it is, the less the flow looks like a bulk download (and the slower it is).
    #[serde(default = "default_stealth_rate")]
    pub stealth_rate_mbps: u32,
}

impl Default for TrafficShapingConfig {
    fn default() -> Self {
        TrafficShapingConfig {
            enabled: false,
            idle_gap_mean_ms: default_shaping_gap_mean(),
            idle_gap_min_ms: default_shaping_gap_min(),
            idle_gap_max_ms: default_shaping_gap_max(),
            budget_bytes_per_sec: default_shaping_budget(),
            min_size: default_shaping_min_size(),
            max_size: default_shaping_max_size(),
            stealth: false,
            stealth_rate_mbps: default_stealth_rate(),
        }
    }
}

impl TrafficShapingConfig {
    /// Shared active shaping contract for local INI and authenticated peer settings.
    pub fn validate(&self, label: &str) -> anyhow::Result<()> {
        let shaping = self;
        if shaping.enabled {
            if shaping.idle_gap_mean_ms == 0
                || shaping.idle_gap_min_ms == 0
                || shaping.idle_gap_max_ms == 0
                || shaping.budget_bytes_per_sec == 0
                || shaping.min_size == 0
                || shaping.max_size == 0
            {
                anyhow::bail!("{label} durations, sizes and budget must be positive");
            }
            if shaping.stealth && shaping.stealth_rate_mbps == 0 {
                anyhow::bail!(
                    "{label}.stealth_rate_mbps must be positive when stealth mode is enabled"
                );
            }
            if shaping.idle_gap_min_ms > shaping.idle_gap_max_ms {
                anyhow::bail!("{label}.idle_gap_min_ms must be <= idle_gap_max_ms");
            }
            if shaping.min_size > shaping.max_size {
                anyhow::bail!("{label}.min_size must be <= max_size");
            }
            if usize::from(shaping.max_size) > crate::protocol::packet::MAX_TUNNEL_MTU {
                anyhow::bail!(
                    "{label}.max_size must be <= {}",
                    crate::protocol::packet::MAX_TUNNEL_MTU
                );
            }
            if shaping.budget_bytes_per_sec < u32::from(shaping.max_size) {
                anyhow::bail!("{label}.budget_bytes_per_sec must be at least max_size");
            }
        }

        Ok(())
    }

    /// Resolve to the protocol-layer [`crate::protocol::ShapingConfig`].
    pub fn to_shaping(&self) -> crate::protocol::ShapingConfig {
        crate::protocol::ShapingConfig {
            enabled: self.enabled,
            idle_gap_mean_ms: self.idle_gap_mean_ms,
            idle_gap_min_ms: self.idle_gap_min_ms,
            idle_gap_max_ms: self.idle_gap_max_ms,
            budget_bytes_per_sec: self.budget_bytes_per_sec,
            min_size: self.min_size,
            max_size: self.max_size,
            stealth: self.stealth,
            stealth_rate_mbps: self.stealth_rate_mbps,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct TcpConfig {
    #[serde(default = "default_true")]
    pub nodelay: bool,
    #[serde(default = "default_keepalive")]
    pub keepalive_secs: u64,
    #[serde(default)]
    pub send_buffer_size: u32,
    #[serde(default)]
    pub recv_buffer_size: u32,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            nodelay: default_true(),
            keepalive_secs: default_keepalive(),
            send_buffer_size: 0,
            recv_buffer_size: 0,
        }
    }
}

#[cfg(test)]
mod tcp_autotuning_default_tests {
    use super::*;
    use crate::config::format::IniDoc;
    use crate::config::server::{ProfileConfig, ServerConfig};

    #[test]
    fn constructors_sparse_ini_and_api_use_the_same_tcp_defaults() {
        let doc = IniDoc::parse("[profile:edge]\n").unwrap();
        let ini = ServerConfig::from_ini(&doc).unwrap();
        let values = [
            TcpConfig::default(),
            serde_json::from_str::<TcpConfig>("{}").unwrap(),
            ProfileConfig::baseline().performance.tcp,
            ProfileConfig::new_profile().performance.tcp,
            ini.profiles[0].performance.tcp.clone(),
        ];
        for tcp in values {
            assert_eq!(
                (
                    tcp.nodelay,
                    tcp.keepalive_secs,
                    tcp.send_buffer_size,
                    tcp.recv_buffer_size
                ),
                (true, 60, 0, 0)
            );
        }
    }

    #[test]
    fn explicit_manual_and_zero_values_survive_ini_and_api_roundtrips() {
        for (send, receive) in [(0, 0), (262144, 131072), (1048576, 4194304)] {
            let text=format!("[profile:edge]\nperf.tcp.send_buffer_size = {send}\nperf.tcp.recv_buffer_size = {receive}\n");
            let cfg = ServerConfig::from_ini(&IniDoc::parse(&text).unwrap()).unwrap();
            let encoded = cfg.to_ini_string();
            let again = ServerConfig::from_ini(&IniDoc::parse(&encoded).unwrap()).unwrap();
            let api: ServerConfig =
                serde_json::from_value(serde_json::to_value(&again).unwrap()).unwrap();
            let tcp = &api.profiles[0].performance.tcp;
            assert_eq!(
                (tcp.send_buffer_size, tcp.recv_buffer_size),
                (send, receive)
            );
            assert!(encoded.contains(&format!("perf.tcp.send_buffer_size = {send}")));
            assert!(encoded.contains(&format!("perf.tcp.recv_buffer_size = {receive}")));
        }
    }

    #[test]
    fn one_manual_override_does_not_pin_the_other_direction() {
        let doc = IniDoc::parse("[profile:edge]\nperf.tcp.recv_buffer_size = 262144\n").unwrap();
        let cfg = ServerConfig::from_ini(&doc).unwrap();
        let tcp = &cfg.profiles[0].performance.tcp;
        assert_eq!((tcp.send_buffer_size, tcp.recv_buffer_size), (0, 262144));
    }
}

/// Socket buffers for a UDP listener. Separate from [`TcpConfig`] because the two need
/// opposite defaults, not because the knobs differ.
///
/// TCP defaults to leaving socket buffers to the OS. A non-zero operator override sets
/// SO_SNDBUF/SO_RCVBUF and disables the corresponding Linux autotuning. **UDP has
/// no autotuning at all**: the socket keeps whatever `net.core.rmem_default` was at creation
/// — 208 KB on a stock kernel, only tens of milliseconds of traffic at tunnel speeds. One
/// scheduling stall and the kernel drops datagrams, and every dropped datagram is a lost TCP
/// segment *inside* somebody's tunnel, so their connection halves its window.
///
/// The server used to set neither, relying on the installer to raise `net.core.rmem_max` —
/// which does nothing on its own, because `rmem_max` is a CEILING for explicit requests, not
/// a default. A container, a hand-started binary or a pre-existing install therefore ran on
/// the 208 KB default no matter what the installer wrote. (Audit 2026-08-02, §14.)
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct UdpPerfConfig {
    /// `SO_SNDBUF`. `0` leaves the kernel value alone — an undersized send buffer only
    /// applies backpressure, it never loses data, and pinning a size here would *lower* it
    /// on a host tuned for exactly this workload.
    #[serde(default)]
    pub send_buffer_size: u32,
    /// `SO_RCVBUF`. A real default rather than "leave it alone", for the reason above.
    /// `0` opts back out to the kernel value.
    #[serde(default = "default_udp_recv_buffer")]
    pub recv_buffer_size: u32,
    /// Round-trip state: omitted size enables bounded auto-grow, while an explicit size is
    /// a fixed operator override. This bit must cross the structured JSON API as well as the
    /// INI codec; hiding it made any unrelated panel save turn a fixed override back into
    /// automatic mode and silently remove `perf.udp.recv_buffer_size` from disk.
    #[serde(default = "default_true")]
    pub recv_buffer_auto: bool,
}

impl Default for UdpPerfConfig {
    fn default() -> Self {
        UdpPerfConfig {
            send_buffer_size: 0,
            recv_buffer_size: default_udp_recv_buffer(),
            recv_buffer_auto: true,
        }
    }
}

fn default_udp_recv_buffer() -> u32 {
    crate::transport_core::udp_buffer::SERVER_INITIAL_RECV_BYTES
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct TunPerfConfig {
    #[serde(default = "default_tun_buf")]
    pub read_buffer_size: usize,
}

#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct ConnectionConfig {
    #[serde(default = "default_max_clients")]
    pub max_clients: u32,
    #[serde(default = "default_handshake_timeout")]
    pub handshake_timeout_secs: u64,
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout_secs: u64,
    /// New-connection rate limit (per source IP): at most `new_session_rate_max`
    /// fresh sessions per `new_session_rate_window_secs`. Throttles connection
    /// floods without affecting established tunnels. Was hardcoded 10/60.
    #[serde(default = "default_new_session_rate_max")]
    pub new_session_rate_max: usize,
    #[serde(default = "default_new_session_rate_window_secs")]
    pub new_session_rate_window_secs: u64,
}

fn default_log_level() -> String {
    "info".into()
}

#[cfg(test)]
mod tests {

    /// A profile written by the desktop GUI must produce NO "check the spelling" report.
    ///
    /// The keys below are platform/lifecycle fields the Rust connection parser does not read.
    /// They belong in `GUI_ONLY_CLIENT_KEYS`; when they were
    /// missing from it, `check-config --client` failed with exit 1 on a perfectly correct
    /// profile and called 22 valid keys misspellings. Asserting on the list itself rather than
    /// on the command keeps the failure message pointed at the cause — add a key to the GUI
    /// and this test names it. (Audit 2026-08-03, F1.)
    #[test]
    fn gui_only_list_covers_every_desktop_key() {
        let gui_only = [
            // profile metadata / desktop-side connection knobs
            "name",
            // platform-specific interface handling
            "dev_node",
            "windows_disable_sharing",
            "windows_persistent_adapter",
            "metric",
            "persist_tun",
            "route_file",
            // platform-owned
            "allow_lan",
            "apps",
            "apps_mode",
        ];
        let missing: Vec<_> = gui_only
            .iter()
            .filter(|k| !super::GUI_ONLY_CLIENT_KEYS.contains(k))
            .collect();
        assert!(
            missing.is_empty(),
            "GUI_ONLY_CLIENT_KEYS is missing {} key(s) the desktop clients write — \
             `check-config --client` will report them as misspellings on a valid profile: {:?}",
            missing.len(),
            missing
        );
    }

    /// The GUI-key exemption must not leak out of `[qeli]`.
    ///
    /// The list exists so a desktop profile is not reported as 22 misspellings. Matching on the
    /// NAME alone extended that pardon to every section: `[logging] reconnect = false` looks
    /// accepted and is read by nobody, which is precisely the silent-default failure the
    /// unknown-key check was built to catch — and the wider the list grew, the wider that hole
    /// got. Both halves are asserted here, because a fix for one that breaks the other just
    /// moves the problem.
    #[test]
    fn gui_key_exemption_is_scoped_to_the_qeli_section() {
        let doc = super::format::IniDoc::parse(
            "[qeli]\nserver = 1.2.3.4:443\nuser = u\npass = p\nreconnect = false\n\
             [logging]\nreconnect = false\n",
        )
        .expect("parses");
        let _ = super::client::ClientConfig::from_ini(&doc).expect("valid client config");
        let unknown = super::unknown_keys(&doc, true);
        assert!(
            unknown.iter().any(|k| k == "[logging] reconnect"),
            "a GUI key under the wrong section must still be reported, got {unknown:?}"
        );
        assert!(
            !unknown.iter().any(|k| k == "reconnect"),
            "the same key in [qeli] is a real desktop setting and must stay exempt, got {unknown:?}"
        );
    }

    #[test]
    fn retired_key_exemption_is_scoped_to_its_historical_section() {
        assert!(super::is_retired_key("[auth]", "password_hash"));
        assert!(super::is_retired_key("[auth]", "token_ttl_secs"));
        assert!(!super::is_retired_key("[web]", "token_ttl_secs"));
        assert!(!super::is_retired_key("[logging]", "password_hash"));

        assert!(super::is_retired_key("[qeli]", "obf.cipher"));
        assert!(super::is_retired_key(
            "[profile:tcp]",
            "perf.tun.write_buffer_size"
        ));
        assert!(!super::is_retired_key("[logging]", "obf.cipher"));
    }

    /// A wire mode that needs a stream must not validate on a datagram transport.
    ///
    /// `proto` and `mode` were each checked against their own enum and never against each
    /// other, so `udp` + `reality-tls` passed here while the SERVER refuses it — the client
    /// could not reach any working profile, and failed later and less clearly. `reality-tls` is
    /// the dangerous half: nothing in the name says TCP, so the operator believes they have the
    /// strongest masking available while the datagram path falls back to fake-tls framing.
    /// (Audit 2026-08-03, P2.)
    #[test]
    fn stream_only_wire_modes_are_refused_on_udp() {
        // Each mode carries whatever IT requires (a REALITY short_id and a pinned key, an
        // obfs key), so this test fails on the transport pairing and nothing else.
        let profile = |proto: &str, mode: &str| {
            let extra = match mode {
                "reality-tls" => concat!(
                    "reality_sid = 0123456789abcdef\n",
                    "sni = www.cloudflare.com\n",
                    "key = 1111111111111111111111111111111111111111111111111111111111111111\n"
                ),
                "obfs" => "obfs_key = deadbeefcafe\n",
                _ => "",
            };
            format!(
                "[qeli]\nserver = 1.2.3.4:443\nuser = u\npass = p\n\
                 proto = {proto}\nmode = {mode}\n{extra}"
            )
        };
        for mode in ["plain", "reality-tls"] {
            let err = super::parse_client_config(&profile("udp", mode))
                .and_then(|c| c.validate())
                .expect_err(&format!("udp + {mode} must be refused"));
            let msg = err.to_string();
            assert!(
                msg.contains("TCP-only") && msg.contains(mode),
                "the message must name the mode and say why, got: {msg}"
            );
            // The same mode over TCP is exactly what it is for.
            super::parse_client_config(&profile("tcp", mode))
                .and_then(|c| c.validate())
                .unwrap_or_else(|e| panic!("tcp + {mode} must still be accepted: {e}"));
        }
        // ...and the datagram modes are untouched, so this cannot pass by refusing all UDP.
        for mode in ["fake-tls", "obfs"] {
            super::parse_client_config(&profile("udp", mode))
                .and_then(|c| c.validate())
                .unwrap_or_else(|e| panic!("udp + {mode} must be accepted: {e}"));
        }
    }

    #[test]
    fn user_profile_authorization() {
        let all = crate::config::users::UserEntry {
            username: "all".into(),
            password_hash: "x".into(),
            ..Default::default()
        };
        let tcp_only = crate::config::users::UserEntry {
            username: "tcp_only".into(),
            password_hash: "x".into(),
            profiles: vec!["tcp".into()],
            ..Default::default()
        };
        // empty profiles list => allowed on every interface
        assert!(all.allowed_on_profile("tcp"));
        assert!(all.allowed_on_profile("udp"));
        // restricted user: only its listed profile, blocked elsewhere
        assert!(tcp_only.allowed_on_profile("tcp"));
        assert!(!tcp_only.allowed_on_profile("udp"));
    }

    use crate::config::set_section_keys;

    #[test]
    fn set_section_keys_replaces_in_place_and_keeps_comments() {
        let src = "\
; keep me
[auth]
users_file = /etc/qeli/users.conf   ; inline note preserved elsewhere
brute_force.max_attempts = 5
brute_force.window_secs = 300
brute_force.lockout_secs = 900

[web]
enabled = true
";
        let out = set_section_keys(
            src,
            "auth",
            &[
                ("brute_force.max_attempts", "3".into()),
                ("brute_force.window_secs", "60".into()),
                ("brute_force.lockout_secs", "120".into()),
            ],
        );
        // Comments and the untouched [web] section survive.
        assert!(out.contains("; keep me"));
        assert!(out.contains("[web]\nenabled = true"));
        assert!(out.contains("users_file = /etc/qeli/users.conf"));
        // Values updated in place (no duplicates).
        assert!(out.contains("brute_force.max_attempts = 3"));
        assert!(out.contains("brute_force.window_secs = 60"));
        assert!(out.contains("brute_force.lockout_secs = 120"));
        assert_eq!(out.matches("brute_force.max_attempts").count(), 1);
        // Re-parses cleanly and the new values land under [auth].
        let auth = crate::config::format::IniDoc::parse(&out)
            .unwrap()
            .section("auth")
            .unwrap()
            .clone();
        assert_eq!(auth.parse_or::<u32>("brute_force.max_attempts", 0), 3);
        assert_eq!(auth.parse_or::<u64>("brute_force.window_secs", 0), 60);
        assert_eq!(auth.parse_or::<u64>("brute_force.lockout_secs", 0), 120);
    }

    #[test]
    fn set_section_keys_appends_missing_keys_into_existing_section() {
        // [auth] present but relies on brute_force defaults (keys absent).
        let src = "[auth]\nusers_file = /etc/qeli/users.conf\n\n[web]\nenabled = true\n";
        let out = set_section_keys(src, "auth", &[("brute_force.max_attempts", "7".into())]);
        let doc = crate::config::format::IniDoc::parse(&out).unwrap();
        assert_eq!(
            doc.section("auth")
                .unwrap()
                .parse_or::<u32>("brute_force.max_attempts", 0),
            7
        );
        // Inserted under [auth], not [web].
        assert!(out.contains("[web]\nenabled = true"));
        assert!(out.contains("brute_force.max_attempts = 7"));
    }

    #[test]
    fn set_section_keys_creates_absent_section() {
        let src = "[web]\nenabled = true\n";
        let out = set_section_keys(src, "auth", &[("brute_force.lockout_secs", "42".into())]);
        assert!(out.contains("[auth]"));
        let doc = crate::config::format::IniDoc::parse(&out).unwrap();
        assert_eq!(
            doc.section("auth")
                .unwrap()
                .parse_or::<u64>("brute_force.lockout_secs", 0),
            42
        );
    }

    #[test]
    fn set_section_keys_ignores_commented_key_and_trailing_newline() {
        let no_nl = "[auth]\n; brute_force.max_attempts = 99\nusers_file = /etc/qeli/users.conf";
        let out = set_section_keys(no_nl, "auth", &[("brute_force.max_attempts", "4".into())]);
        // The commented line is left intact; a fresh active key is added.
        assert!(out.contains("; brute_force.max_attempts = 99"));
        assert!(out.contains("brute_force.max_attempts = 4"));
        // Input had no trailing newline → output has none either.
        assert!(!out.ends_with('\n'));
    }

    #[test]
    fn disabled_obfuscation_rejects_nonfinite_json_values_but_keeps_finite_tuning() {
        for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut pushed = super::PushedObf::default();
            pushed.padding.enabled = false;
            pushed.padding.probability = value;
            assert!(pushed.validate("obf").is_err());
            for field in 0..3 {
                let mut cfg = super::RecordizerConfig {
                    policy: "off".into(),
                    ..Default::default()
                };
                match field {
                    0 => cfg.record.small_min_ratio = value,
                    1 => cfg.record.small_max_ratio = value,
                    _ => cfg.record.full_probability = value,
                }
                assert!(cfg.validate("recordizer").is_err());
            }
        }
        let mut pushed = super::PushedObf::default();
        pushed.padding.enabled = false;
        pushed.padding.probability = -10.0;
        let mut recordizer = super::RecordizerConfig {
            policy: "off".into(),
            ..Default::default()
        };
        recordizer.record.small_min_ratio = -10.0;
        recordizer.record.small_max_ratio = 42.0;
        recordizer.record.full_probability = 3.0;
        pushed.recordizer = Some(recordizer);
        pushed.validate("obf").unwrap();
        let wire = serde_json::to_string(&pushed).unwrap();
        let restored: super::PushedObf = serde_json::from_str(&wire).unwrap();
        assert_eq!(restored.padding.probability, -10.0);
        assert_eq!(restored.recordizer.unwrap().record.small_max_ratio, 42.0);
    }

    #[test]
    fn disabled_recordizer_ignores_dormant_tuning_until_reenabled() {
        let mut recordizer = super::RecordizerConfig {
            policy: "off".into(),
            ..Default::default()
        };
        recordizer.batch.delay_min_ms = 10;
        recordizer.batch.delay_max_ms = 1;
        recordizer.batch.max_packets = 0;
        recordizer.fragment.reassembly_timeout_ms = 0;
        recordizer
            .validate("recordizer")
            .expect("policy=off must ignore dormant tuning");

        recordizer.policy = "prefer".into();
        assert!(
            recordizer.validate("recordizer").is_err(),
            "reenabling the feature must validate the retained tuning"
        );
    }

    #[test]
    fn shaping_stealth_rate_is_required_only_when_stealth_is_active() {
        let mut pushed = super::PushedObf::default();
        pushed.traffic_shaping.enabled = true;
        pushed.traffic_shaping.stealth = false;
        pushed.traffic_shaping.stealth_rate_mbps = 0;
        pushed
            .validate("obf")
            .expect("inactive stealth rate is dormant");

        pushed.traffic_shaping.stealth = true;
        let error = pushed.validate("obf").unwrap_err().to_string();
        assert!(error.contains("stealth_rate_mbps"), "wrong error: {error}");
    }
}
fn default_log_format() -> String {
    "plain".into()
}
fn default_log_time_format() -> String {
    "datetime".into()
}
fn default_true() -> bool {
    true
}
fn default_false() -> bool {
    false
}
fn default_padding_min() -> u16 {
    32
}
fn default_padding_max() -> u16 {
    512
}
fn default_one() -> f64 {
    1.0
}
// Handshake-record split sizes. The point is that the ServerHello must not arrive
// in ONE segment, where a signature matcher can read it whole — not that it be
// shredded. The old 64/512/16 cut a ~2 KB ServerHello into ~16 segments of ~125 B,
// which defeats the matcher but is itself an anomaly: no real TLS server writes
// like that, so it trades one tell for another. 256/1024/4 gives 2-4 plausibly
// sized segments — indistinguishable from ordinary TCP segmentation.
fn default_frag_min() -> u16 {
    256
}
fn default_frag_max() -> u16 {
    1024
}
fn default_frag_max_per_packet() -> u16 {
    4
}
fn default_heartbeat_interval() -> u64 {
    15_000
}
fn default_heartbeat_data_size() -> u16 {
    16
}
fn default_heartbeat_jitter() -> u64 {
    5_000
}
fn default_round_sizes() -> Vec<u16> {
    vec![64, 128, 256, 512, 1024, 1500]
}
fn default_recordizer_policy() -> String {
    "prefer".into()
}
fn default_recordizer_delay_min() -> u64 {
    2
}
fn default_recordizer_batch_mode() -> String {
    "opportunistic".into()
}

#[cfg(test)]
mod recordizer_batch_mode_tests {
    use super::*;
    #[test]
    fn absent_mode_is_opportunistic_and_explicit_modes_are_preserved() {
        let batch: RecordizerBatchConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(batch.mode, "opportunistic");
        let defaults: RecordizerConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(defaults.policy, "prefer");
        assert_eq!(RecordizerConfig::default().batch.mode, "opportunistic");
        let explicit: RecordizerConfig =
            serde_json::from_str(r#"{"policy":"off","batch":{"mode":"timed"}}"#).unwrap();
        assert_eq!(explicit.policy, "off");
        assert_eq!(explicit.batch.mode, "timed");
        let doc = format::IniDoc::parse("[profile:test]\ntransport = udp\n").unwrap();
        let sparse = server::ServerConfig::from_ini(&doc).unwrap();
        assert_eq!(sparse.profiles[0].obfuscation.recordizer.policy, "prefer");
        assert_eq!(
            sparse.profiles[0].obfuscation.recordizer.batch.mode,
            "opportunistic"
        );
        assert!(sparse.profiles[0].performance.udp.recv_buffer_auto);
        for policy in ["off", "required", "prefer"] {
            let text = format!("[profile:test]\ntransport = udp\nobf.recordizer.policy = {policy}\nobf.recordizer.batch.mode = timed\nperf.udp.recv_buffer_size = 4194304\n");
            let doc = format::IniDoc::parse(&text).unwrap();
            let cfg = server::ServerConfig::from_ini(&doc).unwrap();
            let saved = cfg.to_ini_string();
            let restored =
                server::ServerConfig::from_ini(&format::IniDoc::parse(&saved).unwrap()).unwrap();
            assert_eq!(restored.profiles[0].obfuscation.recordizer.policy, policy);
            assert_eq!(
                restored.profiles[0].obfuscation.recordizer.batch.mode,
                "timed"
            );
            assert!(!restored.profiles[0].performance.udp.recv_buffer_auto);
        }
        let mut cfg = RecordizerConfig {
            policy: "required".into(),
            ..Default::default()
        };
        cfg.batch.mode = "opportunistic".into();
        cfg.validate("test").unwrap();
        let round_trip: RecordizerConfig =
            serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
        assert_eq!(round_trip.batch.mode, "opportunistic");
        cfg.batch.mode = "unknown".into();
        assert!(cfg.validate("test").is_err());
    }
}
fn default_recordizer_delay_max() -> u64 {
    8
}
fn default_recordizer_max_packets() -> u16 {
    16
}
fn default_recordizer_queue_bytes() -> u32 {
    256 * 1024
}
fn default_recordizer_small_min_ratio() -> f64 {
    0.25
}
fn default_recordizer_small_max_ratio() -> f64 {
    0.875
}
fn default_recordizer_full_probability() -> f64 {
    0.72
}
fn default_recordizer_reassembly_timeout() -> u64 {
    3_000
}
fn default_recordizer_max_inflight() -> u16 {
    64
}
fn default_recordizer_reassembly_bytes() -> u32 {
    4 * 1024 * 1024
}
fn default_recordizer_max_fragments() -> u16 {
    64
}
fn default_shaping_gap_mean() -> u64 {
    700
}
fn default_shaping_gap_min() -> u64 {
    40
}
fn default_shaping_gap_max() -> u64 {
    6_000
}
fn default_shaping_budget() -> u32 {
    16 * 1024
}
fn default_shaping_min_size() -> u16 {
    64
}
fn default_shaping_max_size() -> u16 {
    1024
}
fn default_stealth_rate() -> u32 {
    2
}
fn default_keepalive() -> u64 {
    60
}
fn default_tun_buf() -> usize {
    65535
}
fn default_max_clients() -> u32 {
    128
}
fn default_handshake_timeout() -> u64 {
    10
}
fn default_idle_timeout() -> u64 {
    300
}
fn default_new_session_rate_max() -> usize {
    10
}
fn default_new_session_rate_window_secs() -> u64 {
    60
}
#[derive(Debug, Default, Deserialize, Serialize, Clone)]
pub struct QuicMaskingConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,
}

/// AmneziaWG-style junk-record pre-handshake (F2). In `obfs` mode only, when
/// `enabled && jc > 0`, the sender emits `jc` junk records (each `jmin..=jmax`
/// random bytes) and the receiver reads+discards exactly `jc` of them, right
/// before the 12-byte ChaCha20 nonce exchange (after the WS front handshake when
/// fronting=websocket, else right after TCP connect). Both ends MUST share the
/// same `jc`; `jmin`/`jmax` are sender-only. Off by default => zero extra bytes
/// => byte-identical to the current wire. Caps: `jc <= 128`, record len <= 1400
/// (enforced at config load — warn+clamp, never panic — to bound memory).
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct AwgConfig {
    #[serde(default = "default_false")]
    pub enabled: bool,
    /// Junk record count sent before the nonce exchange. 0 = disabled. Capped 128.
    #[serde(default = "default_awg_jc")]
    pub jc: u32,
    /// Minimum junk record length (bytes). Sender-only.
    #[serde(default = "default_awg_jmin")]
    pub jmin: u16,
    /// Maximum junk record length (bytes); require jmin <= jmax <= 1400. Sender-only.
    #[serde(default = "default_awg_jmax")]
    pub jmax: u16,
}

impl Default for AwgConfig {
    fn default() -> Self {
        AwgConfig {
            enabled: false,
            jc: default_awg_jc(),
            jmin: default_awg_jmin(),
            jmax: default_awg_jmax(),
        }
    }
}

impl AwgConfig {
    /// Hard cap on junk record count (bounds memory / handshake cost).
    pub const JC_CAP: u32 = 128;
    /// Hard cap on a single junk record length (bounds memory).
    pub const LEN_CAP: u16 = 1400;

    /// Clamp out-of-range fields to their valid domain, logging a warning for each
    /// change. NEVER panics — a bad hand-written value degrades gracefully instead
    /// of aborting the daemon. Called at config load (server profile + client).
    pub fn sanitize(&mut self, ctx: &str) {
        if self.jc > Self::JC_CAP {
            log::warn!(
                "{}: obf.awg.jc {} exceeds cap {}, clamping",
                ctx,
                self.jc,
                Self::JC_CAP
            );
            self.jc = Self::JC_CAP;
        }
        if self.jmax > Self::LEN_CAP {
            log::warn!(
                "{}: obf.awg.jmax {} exceeds cap {}, clamping",
                ctx,
                self.jmax,
                Self::LEN_CAP
            );
            self.jmax = Self::LEN_CAP;
        }
        if self.jmin > self.jmax {
            log::warn!(
                "{}: obf.awg.jmin {} > jmax {}, clamping jmin to jmax",
                ctx,
                self.jmin,
                self.jmax
            );
            self.jmin = self.jmax;
        }
    }
}

fn default_awg_jc() -> u32 {
    0
}
fn default_awg_jmin() -> u16 {
    40
}
fn default_awg_jmax() -> u16 {
    300
}

pub mod editor;
pub mod peer_cipher;
pub mod policy;

pub mod route_file;
