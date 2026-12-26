//! Flat-INI mapping for the server config (and the inline / standalone user
//! database), the server-side counterpart to [`crate::config::client`].
//!
//! Layout:
//! ```ini
//! [server]
//! firewall = managed
//! isolate_profiles = true
//!
//! [auth]
//! users_file = /etc/qeli/users.conf
//! require_client_key_proof = true
//! brute_force.max_attempts = 5
//!
//! [web]
//! enabled = true
//! bind = 127.0.0.1
//! port = 8080
//!
//! [logging]
//! level = info
//!
//! [profile:tcp]
//! bind.address = 0.0.0.0
//! bind.port = 443
//! bind.transport = tcp
//! tun.name = vpn0
//! tun.address = 10.9.0.1
//! pool.cidr = 10.9.0.0/24
//! pool.exclude = 10.9.0.1, 10.9.0.5
//! pool.reservation.bob = 10.9.0.100
//! routing.nat.enabled = true
//! routing.nat.interface = eth0
//! route = 10.20.0.0/16 gateway=10.9.0.1 metric=100
//! obf.mode = fake-tls
//! obf.padding.min_bytes = 32
//! ...
//!
//! [user:alice]          ; optional inline users (else use users_file)
//! profiles = tcp, udp
//!
//! [group:staff]
//! bandwidth_limit_mbps = 100
//! ```
//!
//! Nested structs are flattened to dotted keys (`bind.port`); the only
//! arrays-of-objects (advertised routes, inline users/groups, per-user routes)
//! get dedicated repeated keys or `[kind:instance]` sections. Reads default
//! every missing key to its serde default, so a sparse hand-written file still
//! yields a fully-valid config.

use crate::config::format::{IniDoc, Section};
use crate::config::server::*;
use crate::config::users::{BandwidthLimit, GroupTemplate, UserEntry, UserRoute, UsersDb};
use std::collections::HashMap;

// ---------- serde baselines (real defaults live in #[serde(default)] fns) ----

/// A `ProfileConfig` with every per-field serde default applied. This is deliberately the
/// upgrade-compatible parser baseline; the panel uses [`ProfileConfig::new_profile`] so new
/// profiles can adopt newer safe defaults without changing sparse existing configs.
fn baseline_profile() -> ProfileConfig {
    ProfileConfig::baseline()
}

fn baseline_auth() -> AuthConfig {
    serde_json::from_str(r#"{"brute_force":{}}"#).expect("baseline auth skeleton is valid")
}

/// The serde-default WebConfig, used when the file has no `[web]` section. The DERIVED
/// `Default` gives `csrf=false` / `persist_session_key=false` / `session_ttl_secs=0` —
/// the fail-OPEN opposite of the serde defaults (`csrf=true`, …). It is only latent today
/// because `enabled` is false either way, but a fail-open value one refactor from being
/// live is not worth leaving. Mirrors baseline_auth. (L6)
fn baseline_web() -> WebConfig {
    serde_json::from_str("{}").expect("baseline web skeleton is valid")
}

fn baseline_logging() -> crate::config::LoggingConfig {
    serde_json::from_str("{}").expect("baseline logging skeleton is valid")
}

// ---------------------------- small put helpers ------------------------------

fn put_str(sec: &mut Section, key: &str, val: &str) {
    sec.set(key, val);
}
fn put<T: ToString>(sec: &mut Section, key: &str, val: T) {
    sec.set(key, val.to_string());
}
/// Always emit the key (even for an empty list) so that an empty array is
/// explicit on the wire and survives a round-trip — `from_ini` then reads the
/// exact list when the key is present, and only falls back to the serde default
/// when the key is entirely absent (sparse hand-written file).
fn put_list(sec: &mut Section, key: &str, vals: &[String]) {
    sec.set(key, vals.join(", "));
}

// ================================ ServerConfig ===============================

impl ServerConfig {
    /// Parse a server config from the flat-INI format.
    pub fn from_ini(doc: &IniDoc) -> anyhow::Result<ServerConfig> {
        let mut singletons = std::collections::HashSet::new();
        for section in &doc.sections {
            match section.kind.as_str() {
                "server" | "auth" | "web" | "logging" => {
                    if section.instance.is_some() || !singletons.insert(section.kind.as_str()) {
                        anyhow::bail!("server config: {} must be a unique singleton section without an instance", section.header());
                    }
                }
                "profile" | "user" | "group" => {}
                _ => anyhow::bail!("server config: unknown section {}", section.header()),
            }
        }
        // Repeatable section instances are executable/configuration identities, not display
        // labels. Validate file-authored names at the same boundary as panel-authored names;
        // otherwise a manual `[profile:]` is silently normalised/dropped and an overlong
        // profile reaches iptables comments that cannot represent it.
        for kind in ["profile", "user", "group"] {
            let mut seen = std::collections::HashSet::new();
            for section in doc.sections_of(kind) {
                let name = section.instance.as_deref().unwrap_or("");
                if !seen.insert(name) {
                    anyhow::bail!("server config: duplicate [{kind}:{name}] section");
                }
                if kind == "profile" && !crate::util::is_valid_profile_name(name) {
                    anyhow::bail!("server config: invalid profile name {name:?}; commas and path separators are not allowed in profile names");
                }
                if !crate::util::is_valid_ident(name) {
                    anyhow::bail!(
                        "server config: invalid [{kind}:<name>] instance {name:?} (must be 1..=128 bytes, without edge whitespace or control characters)"
                    );
                }
            }
        }
        let firewall = match doc.section("server") {
            Some(section) => match section.all("firewall").as_slice() {
                [] => FirewallMode::default(),
                [value] => value
                    .parse()
                    .map_err(|why| anyhow::anyhow!("[server] firewall: {why}, got {value:?}"))?,
                _ => anyhow::bail!("[server] firewall must appear at most once"),
            },
            None => FirewallMode::default(),
        };
        let mut cfg = ServerConfig {
            firewall,
            isolate_profiles: match doc
                .section("server")
                .map(|section| section.all("isolate_profiles"))
            {
                None => false,
                Some(values) => match values.as_slice() {
                    [] => false,
                    [value] if value.eq_ignore_ascii_case("true") => true,
                    [value] if value.eq_ignore_ascii_case("false") => false,
                    [_] => anyhow::bail!("[server] isolate_profiles must be true or false"),
                    _ => anyhow::bail!("[server] isolate_profiles must appear at most once"),
                },
            },
            inter_profile_allow: doc
                .section("server")
                .map(|section| {
                    section
                        .all("inter_profile_allow")
                        .into_iter()
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
            auth: doc
                .section("auth")
                .map(auth_from)
                .unwrap_or_else(baseline_auth),
            // serde-baseline (not derived Default) when the section is absent — see
            // baseline_web/baseline_logging for why the derived default is fail-open. (L6)
            web: doc
                .section("web")
                .map(web_from)
                .unwrap_or_else(baseline_web),
            logging: doc
                .section("logging")
                .map(logging_from)
                .unwrap_or_else(baseline_logging),
            ..Default::default()
        };
        // Reject duplicate identities before folding sections into runtime entries.
        let users: Vec<UserEntry> = doc.sections_of("user").map(user_from).collect();
        if !users.is_empty() {
            // Both sources are intentional: the worker merges them and the external file wins
            // duplicate users/groups. Only flag an explicit path so operators can see the
            // precedence rule without warning on the ordinary default.
            let explicit_users_file = doc
                .section("auth")
                .and_then(|s| s.get("users_file"))
                .is_some();
            if explicit_users_file {
                log::warn!(
                    "config: both inline [user:*] blocks and an explicit auth.users_file \
                     are set — both are loaded; users_file takes precedence on duplicates"
                );
            }
            cfg.auth.users = users;
        }
        for g in doc.sections_of("group") {
            if let Some(name) = &g.instance {
                cfg.auth.groups.insert(name.clone(), group_from(g));
            }
        }
        UsersDb {
            users: cfg.auth.users.clone(),
            groups: cfg.auth.groups.clone(),
        }
        .validate_network_fields()?;
        // [web] / [logging] are populated in the struct-init above (with a serde baseline
        // when absent) — no separate override block needed.

        cfg.profiles = doc.sections_of("profile").map(profile_from).collect();
        if cfg.profiles.is_empty() {
            anyhow::bail!("server config: at least one [profile:<name>] section is required");
        }
        cfg.validate_profile_aliases()?;
        cfg.validate_inter_profile_policy()?;
        Ok(cfg)
    }

    /// Serialize to flat-INI text (the canonical on-disk format; used by the web
    /// "save config" path). Lossless — including an advertised-route `description`,
    /// which is emitted as a trailing `desc=` taking the rest of the line.
    pub fn to_ini_string(&self) -> String {
        let mut doc = IniDoc::new();
        if !self.firewall.is_managed()
            || self.isolate_profiles
            || !self.inter_profile_allow.is_empty()
        {
            let mut server = Section::new("server", None);
            if !self.firewall.is_managed() {
                put(&mut server, "firewall", self.firewall);
            }
            if self.isolate_profiles {
                put(&mut server, "isolate_profiles", self.isolate_profiles);
            }
            for pair in &self.inter_profile_allow {
                server.set("inter_profile_allow", pair.as_str());
            }
            doc.push(server);
        }
        doc.push(auth_to(&self.auth));
        for u in &self.auth.users {
            doc.push(user_to(u));
        }
        let mut groups: Vec<_> = self.auth.groups.iter().collect();
        groups.sort_unstable_by_key(|(name, _)| *name);
        for (name, g) in groups {
            doc.push(group_to(name, g));
        }
        doc.push(web_to(&self.web));
        doc.push(logging_to(&self.logging));
        for p in &self.profiles {
            doc.push(profile_to(p));
        }
        doc.to_string()
    }
}

// -------------------------------- auth --------------------------------------

fn auth_to(a: &AuthConfig) -> Section {
    let mut s = Section::new("auth", None);
    // Runtime loads both sources and merges them, with the external file authoritative on
    // duplicate users/groups. Always preserve the configured path when serializing; dropping it
    // from a mixed config silently changes the access-control list after a panel save/restart.
    put_str(&mut s, "users_file", &a.users_file);
    put(
        &mut s,
        "require_client_key_proof",
        a.require_client_key_proof,
    );
    put(&mut s, "bind_static_to_session", a.bind_static_to_session);
    put(&mut s, "brute_force.enabled", a.brute_force.enabled);
    put(
        &mut s,
        "brute_force.max_attempts",
        a.brute_force.max_attempts,
    );
    put(&mut s, "brute_force.window_secs", a.brute_force.window_secs);
    put(
        &mut s,
        "brute_force.lockout_secs",
        a.brute_force.lockout_secs,
    );
    s
}

fn auth_from(s: &Section) -> AuthConfig {
    let base = baseline_auth();
    let mut a = base.clone();
    a.users_file = s.str_or("users_file", &base.users_file).to_string();
    a.require_client_key_proof =
        s.bool_or("require_client_key_proof", base.require_client_key_proof);
    a.bind_static_to_session = s.bool_or("bind_static_to_session", base.bind_static_to_session);
    a.brute_force.enabled = s.bool_or("brute_force.enabled", base.brute_force.enabled);
    a.brute_force.max_attempts =
        s.parse_or("brute_force.max_attempts", base.brute_force.max_attempts);
    a.brute_force.window_secs = s.parse_or("brute_force.window_secs", base.brute_force.window_secs);
    a.brute_force.lockout_secs =
        s.parse_or("brute_force.lockout_secs", base.brute_force.lockout_secs);
    // users/groups are filled from [user:*]/[group:*] sections by the caller
    a.users = Vec::new();
    a.groups = HashMap::new();
    a
}

// --------------------------------- web --------------------------------------

fn web_to(w: &WebConfig) -> Section {
    let mut s = Section::new("web", None);
    put(&mut s, "enabled", w.enabled);
    put_str(&mut s, "bind", &w.bind);
    put(&mut s, "port", w.port);
    put_str(&mut s, "username", &w.username);
    if !w.password_hash.is_empty() {
        put_str(&mut s, "password_hash", &w.password_hash);
    }
    if w.insecure_no_auth {
        put(&mut s, "insecure_no_auth", true);
    }
    if w.secure_cookie {
        put(&mut s, "secure_cookie", true);
    }
    // Default ON — emit only the opt-out so default configs stay clean.
    if !w.persist_session_key {
        put(&mut s, "persist_session_key", false);
    }
    if w.tls {
        put(&mut s, "tls", true);
    }
    if !w.tls_cert.is_empty() {
        put_str(&mut s, "tls_cert", &w.tls_cert);
    }
    if !w.tls_key.is_empty() {
        put_str(&mut s, "tls_key", &w.tls_key);
    }
    put_list(&mut s, "allowed_ips", &w.allowed_ips);
    if !w.public_host.is_empty() {
        put_str(&mut s, "public_host", &w.public_host);
    }
    put_list(&mut s, "allowed_origins", &w.allowed_origins);
    put_list(&mut s, "trusted_proxies", &w.trusted_proxies);
    if !w.base_path.is_empty() {
        put_str(&mut s, "base_path", &w.base_path);
    }
    if !w.csrf {
        put(&mut s, "csrf", false);
    }
    if w.update_check {
        put(&mut s, "update_check", true);
    }
    if w.session_ttl_secs != 86_400 {
        put(&mut s, "session_ttl_secs", w.session_ttl_secs);
    }
    // Panel-login brute-force policy (independent of `[auth] brute_force`).
    put(&mut s, "brute_force.enabled", w.brute_force.enabled);
    put(
        &mut s,
        "brute_force.max_attempts",
        w.brute_force.max_attempts,
    );
    put(&mut s, "brute_force.window_secs", w.brute_force.window_secs);
    put(
        &mut s,
        "brute_force.lockout_secs",
        w.brute_force.lockout_secs,
    );
    s
}

fn web_from(s: &Section) -> WebConfig {
    let base: WebConfig = serde_json::from_str("{}").unwrap();
    let mut w = base.clone();
    w.enabled = s.bool_or("enabled", base.enabled);
    w.bind = s.str_or("bind", &base.bind).to_string();
    w.port = s.parse_or("port", base.port);
    w.username = s.str_or("username", &base.username).to_string();
    w.password_hash = s.str_or("password_hash", &base.password_hash).to_string();
    w.secure_cookie = s.bool_or("secure_cookie", base.secure_cookie);
    w.insecure_no_auth = s.bool_or("insecure_no_auth", base.insecure_no_auth);
    w.persist_session_key = s.bool_or("persist_session_key", base.persist_session_key);
    w.tls = s.bool_or("tls", base.tls);
    w.tls_cert = s.str_or("tls_cert", &base.tls_cert).to_string();
    w.tls_key = s.str_or("tls_key", &base.tls_key).to_string();
    if s.contains_key("allowed_ips") {
        w.allowed_ips = s.list("allowed_ips");
    }
    w.public_host = s.str_or("public_host", &base.public_host).to_string();
    if s.contains_key("allowed_origins") {
        w.allowed_origins = s.list("allowed_origins");
    }
    if s.contains_key("trusted_proxies") {
        w.trusted_proxies = s.list("trusted_proxies");
    }
    w.base_path = s.str_or("base_path", &base.base_path).to_string();
    w.csrf = s.bool_or("csrf", base.csrf);
    w.update_check = s.bool_or("update_check", base.update_check);
    w.session_ttl_secs = s.parse_or("session_ttl_secs", base.session_ttl_secs);
    w.brute_force.enabled = s.bool_or("brute_force.enabled", base.brute_force.enabled);
    w.brute_force.max_attempts =
        s.parse_or("brute_force.max_attempts", base.brute_force.max_attempts);
    w.brute_force.window_secs = s.parse_or("brute_force.window_secs", base.brute_force.window_secs);
    w.brute_force.lockout_secs =
        s.parse_or("brute_force.lockout_secs", base.brute_force.lockout_secs);
    w
}

// ------------------------------- logging ------------------------------------

fn logging_to(l: &crate::config::LoggingConfig) -> Section {
    let mut s = Section::new("logging", None);
    put_str(&mut s, "level", &l.level);
    if let Some(f) = &l.file {
        put_str(&mut s, "file", f);
    }
    put_str(&mut s, "format", &l.format);
    // Must be written, not just parsed: the panel round-trips the whole config
    // through this writer, so omitting the key here silently resets a user's
    // choice to the default on the next "Save to Disk".
    put_str(&mut s, "time_format", &l.time_format);
    s
}

fn logging_from(s: &Section) -> crate::config::LoggingConfig {
    let base: crate::config::LoggingConfig = serde_json::from_str("{}").unwrap();
    let mut l = base.clone();
    l.level = s.str_or("level", &base.level).to_string();
    l.file = s.get("file").filter(|f| !f.is_empty()).map(str::to_string);
    l.format = s.str_or("format", &base.format).to_string();
    l.time_format = s.str_or("time_format", &base.time_format).to_string();
    l
}

// ------------------------------- profile ------------------------------------

fn profile_to(p: &ProfileConfig) -> Section {
    let mut s = Section::new("profile", Some(p.name.clone()));
    // Emit EVERY key, including those that do nothing on this profile's transport.
    //
    // This used to emit transport-specific keys conditionally, to keep a generated config
    // tidy — but the parser accepts them all, so serialization was lossy in one direction
    // and the panel's Save silently deleted whatever the operator had written for the
    // other transport. Tidiness is not worth a save that loses data.
    // (Audit 2026-07-27, P5.)
    put(&mut s, "enabled", p.enabled);
    put(&mut s, "roaming.enabled", p.roaming.enabled);
    put(&mut s, "roaming.grace_secs", p.roaming.grace_secs);
    put(&mut s, "roaming.max_orphaned", p.roaming.max_orphaned);
    put(
        &mut s,
        "roaming.max_orphan_bytes",
        p.roaming.max_orphan_bytes,
    );
    if let Some(k) = &p.identity_key {
        put_str(&mut s, "identity_key", k);
    }
    for name in &p.previous_names {
        s.set("acl.previous_name", name);
    }
    // bind
    put_str(&mut s, "bind.address", &p.bind.address);
    put(&mut s, "bind.port", p.bind.port);
    put_str(&mut s, "bind.transport", &p.bind.transport);
    for l in &p.bind.listen {
        put_str(&mut s, "listen", l);
    }
    // tun
    put(&mut s, "tun.ip_mode", p.tun.ip_mode);
    put_str(&mut s, "tun.name", &p.tun.name);
    put_str(&mut s, "tun.address", &p.tun.address);
    if let Some(address) = &p.tun.ipv6_address {
        put_str(&mut s, "tun.ipv6_address", address);
    }
    put(&mut s, "tun.mtu", p.tun.mtu);
    put(&mut s, "tun.tx_queue_len", p.tun.tx_queue_len);
    put_str(&mut s, "tun.device_type", &p.tun.device_type);
    put(&mut s, "tun.queues", p.tun.queues);
    // pool
    put_str(&mut s, "pool.cidr", &p.pool.cidr);
    put_list(&mut s, "pool.exclude", &p.pool.exclude);
    let mut reservations: Vec<_> = p.pool.static_reservations.iter().collect();
    reservations.sort_unstable_by_key(|(name, _)| *name);
    for (name, ip) in reservations {
        put_str(&mut s, &format!("pool.reservation.{}", name), ip);
    }
    if !p.pool.ipv6.cidr.is_empty() {
        put_str(&mut s, "pool.ipv6.cidr", &p.pool.ipv6.cidr);
    }
    put_list(&mut s, "pool.ipv6.exclude", &p.pool.ipv6.exclude);
    let mut reservations: Vec<_> = p.pool.ipv6.static_reservations.iter().collect();
    reservations.sort_unstable_by_key(|(name, _)| *name);
    for (name, ip) in reservations {
        put_str(&mut s, &format!("pool.ipv6.reservation.{}", name), ip);
    }
    // routing
    put(
        &mut s,
        "routing.client_to_client",
        p.routing.client_to_client,
    );
    if p.routing.peer_direct {
        put(&mut s, "routing.peer_direct", true);
    }
    if p.routing.peer_direct_lan {
        put(&mut s, "routing.peer_direct_lan", true);
    }
    if p.routing.peer_direct_cipher != super::peer_cipher::PeerCipher::Auto {
        put(
            &mut s,
            "routing.peer_direct_cipher",
            p.routing.peer_direct_cipher.as_str(),
        );
    }
    put(&mut s, "routing.forward_private", p.routing.forward_private);
    put(&mut s, "routing.nat.enabled", p.routing.nat.enabled);
    put_str(&mut s, "routing.nat.interface", &p.routing.nat.interface);
    put(&mut s, "routing.ipv6.mode", p.routing.ipv6.mode);
    if !p.routing.ipv6.interface.is_empty() {
        put_str(&mut s, "routing.ipv6.interface", &p.routing.ipv6.interface);
    }
    put(&mut s, "routing.ipv6.ndp_proxy", p.routing.ipv6.ndp_proxy);
    put_str(
        &mut s,
        "routing.ipv6.ndp_proxy_source",
        &p.routing.ipv6.ndp_proxy_source,
    );
    put(
        &mut s,
        "routing.ipv6.ndp_proxy_router",
        p.routing.ipv6.ndp_proxy_router,
    );
    put(
        &mut s,
        "routing.ipv6.ndp_proxy_override",
        p.routing.ipv6.ndp_proxy_override,
    );
    put(
        &mut s,
        "routing.ipv6.ndp_proxy_announce_interval_secs",
        p.routing.ipv6.ndp_proxy_announce_interval_secs,
    );
    if !p.routing.ipv6.ndp_proxy_interface.is_empty() {
        put_str(
            &mut s,
            "routing.ipv6.ndp_proxy_interface",
            &p.routing.ipv6.ndp_proxy_interface,
        );
    }
    if !p.routing.post_up.is_empty() {
        put_str(&mut s, "routing.post_up", &p.routing.post_up);
    }
    if !p.routing.post_down.is_empty() {
        put_str(&mut s, "routing.post_down", &p.routing.post_down);
    }
    for r in &p.routing.advertised_routes {
        let mut line = r.cidr.clone();
        if let Some(gw) = &r.gateway {
            line.push_str(&format!(" gateway={}", gw));
        }
        if let Some(m) = r.metric {
            line.push_str(&format!(" metric={}", m));
        }
        // `desc=` goes LAST and swallows the rest of the line — a description is free
        // text with spaces, so it cannot be a whitespace-delimited token like the keys
        // above. It used to be dropped here, so ANY structured save silently destroyed
        // a hand-written description; the round-trip is now lossless.
        if let Some(d) = r
            .description
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
        {
            line.push_str(&format!(" desc={}", d));
        }
        put_str(&mut s, "route", &line);
    }
    // dns
    put(&mut s, "dns.enabled", p.dns.enabled);
    put_str(&mut s, "dns.listen", &p.dns.listen);
    if let Some(address) = &p.dns.listen_ipv6 {
        put_str(&mut s, "dns.listen_ipv6", address);
    }
    put(&mut s, "dns.port", p.dns.port);
    put_list(&mut s, "dns.upstream", &p.dns.upstream);
    put_str(&mut s, "dns.upstream_protocol", &p.dns.upstream_protocol);
    put(&mut s, "dns.cache_size", p.dns.cache_size);
    put(&mut s, "dns.timeout_secs", p.dns.timeout_secs);
    put_list(&mut s, "dns.blocklist", &p.dns.blocklist);
    put_list(&mut s, "dns.push_servers", &p.dns.push_servers);
    // dhcp
    put(&mut s, "dhcp.enabled", p.dhcp.enabled);
    put_str(&mut s, "dhcp.listen", &p.dhcp.listen);
    if let Some(v) = &p.dhcp.pool_start {
        put_str(&mut s, "dhcp.pool_start", v);
    }
    if let Some(v) = &p.dhcp.pool_end {
        put_str(&mut s, "dhcp.pool_end", v);
    }
    put(&mut s, "dhcp.lease_time_secs", p.dhcp.lease_time_secs);
    put_str(&mut s, "dhcp.domain_name", &p.dhcp.domain_name);
    // obfuscation
    let o = &p.obfuscation;
    put_str(&mut s, "obf.mode", &o.mode);
    if !o.obfs_key.is_empty() {
        put_str(&mut s, "obf.obfs_key", &o.obfs_key);
    }
    put_str(&mut s, "obf.obfs_fronting", &o.fronting);
    put_str(&mut s, "obf.ws.host", o.ws_host.as_deref().unwrap_or(""));
    put_str(&mut s, "obf.tls.server_name", &o.tls.server_name);
    put(
        &mut s,
        "obf.tls.reality_proxy.enabled",
        o.tls.reality_proxy.enabled,
    );
    put_str(
        &mut s,
        "obf.tls.reality_proxy.target",
        &o.tls.reality_proxy.target,
    );
    put(
        &mut s,
        "obf.tls.reality_proxy.target_port",
        o.tls.reality_proxy.target_port,
    );
    if !o.tls.reality_proxy.short_ids.is_empty() {
        put_list(
            &mut s,
            "obf.tls.reality_proxy.short_ids",
            &o.tls.reality_proxy.short_ids,
        );
    }
    put(
        &mut s,
        "obf.tls.reality_proxy.real_tls",
        o.tls.reality_proxy.real_tls,
    );
    put(
        &mut s,
        "obf.tls.reality_proxy.handrolled",
        o.tls.reality_proxy.handrolled,
    );
    put(
        &mut s,
        "obf.tls.reality_proxy.peek_timeout_ms",
        o.tls.reality_proxy.peek_timeout_ms,
    );
    put(&mut s, "obf.padding.enabled", o.padding.enabled);
    put(&mut s, "obf.padding.min_bytes", o.padding.min_bytes);
    put(&mut s, "obf.padding.max_bytes", o.padding.max_bytes);
    put(&mut s, "obf.padding.randomize", o.padding.randomize);
    put(&mut s, "obf.padding.probability", o.padding.probability);
    put(&mut s, "obf.fragmentation.enabled", o.fragmentation.enabled);
    put(
        &mut s,
        "obf.fragmentation.min_chunk_size",
        o.fragmentation.min_chunk_size,
    );
    put(
        &mut s,
        "obf.fragmentation.max_chunk_size",
        o.fragmentation.max_chunk_size,
    );
    put(
        &mut s,
        "obf.fragmentation.max_fragments_per_packet",
        o.fragmentation.max_fragments_per_packet,
    );
    put(&mut s, "obf.heartbeat.enabled", o.heartbeat.enabled);
    put(&mut s, "obf.heartbeat.interval_ms", o.heartbeat.interval_ms);
    put(
        &mut s,
        "obf.heartbeat.data_size_bytes",
        o.heartbeat.data_size_bytes,
    );
    put(&mut s, "obf.heartbeat.jitter_ms", o.heartbeat.jitter_ms);
    put(
        &mut s,
        "obf.traffic_normalization.enabled",
        o.traffic_normalization.enabled,
    );
    put_list(
        &mut s,
        "obf.traffic_normalization.round_sizes",
        &o.traffic_normalization
            .round_sizes
            .iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>(),
    );
    put(
        &mut s,
        "obf.traffic_shaping.enabled",
        o.traffic_shaping.enabled,
    );
    put(
        &mut s,
        "obf.traffic_shaping.idle_gap_mean_ms",
        o.traffic_shaping.idle_gap_mean_ms,
    );
    put(
        &mut s,
        "obf.traffic_shaping.idle_gap_min_ms",
        o.traffic_shaping.idle_gap_min_ms,
    );
    put(
        &mut s,
        "obf.traffic_shaping.idle_gap_max_ms",
        o.traffic_shaping.idle_gap_max_ms,
    );
    put(
        &mut s,
        "obf.traffic_shaping.budget_bytes_per_sec",
        o.traffic_shaping.budget_bytes_per_sec,
    );
    put(
        &mut s,
        "obf.traffic_shaping.min_size",
        o.traffic_shaping.min_size,
    );
    put(
        &mut s,
        "obf.traffic_shaping.max_size",
        o.traffic_shaping.max_size,
    );
    put(
        &mut s,
        "obf.traffic_shaping.stealth",
        o.traffic_shaping.stealth,
    );
    put(
        &mut s,
        "obf.traffic_shaping.stealth_rate_mbps",
        o.traffic_shaping.stealth_rate_mbps,
    );
    put(&mut s, "obf.recordizer.policy", &o.recordizer.policy);
    put(
        &mut s,
        "obf.recordizer.batch.mode",
        &o.recordizer.batch.mode,
    );
    put(
        &mut s,
        "obf.recordizer.batch.delay_min_ms",
        o.recordizer.batch.delay_min_ms,
    );
    put(
        &mut s,
        "obf.recordizer.batch.delay_max_ms",
        o.recordizer.batch.delay_max_ms,
    );
    put(
        &mut s,
        "obf.recordizer.batch.max_packets",
        o.recordizer.batch.max_packets,
    );
    put(
        &mut s,
        "obf.recordizer.batch.max_queue_bytes",
        o.recordizer.batch.max_queue_bytes,
    );
    put(
        &mut s,
        "obf.recordizer.record.max_payload_bytes",
        o.recordizer.record.max_payload_bytes,
    );
    put(
        &mut s,
        "obf.recordizer.record.small_min_ratio",
        o.recordizer.record.small_min_ratio,
    );
    put(
        &mut s,
        "obf.recordizer.record.small_max_ratio",
        o.recordizer.record.small_max_ratio,
    );
    if !o.recordizer.record.adaptive_udp() {
        put(
            &mut s,
            "obf.recordizer.record.full_probability",
            o.recordizer.record.full_probability,
        );
    }
    put(
        &mut s,
        "obf.recordizer.fragment.enabled",
        o.recordizer.fragment.enabled,
    );
    put(
        &mut s,
        "obf.recordizer.fragment.reassembly_timeout_ms",
        o.recordizer.fragment.reassembly_timeout_ms,
    );
    put(
        &mut s,
        "obf.recordizer.fragment.max_inflight_packets",
        o.recordizer.fragment.max_inflight_packets,
    );
    put(
        &mut s,
        "obf.recordizer.fragment.max_reassembly_bytes",
        o.recordizer.fragment.max_reassembly_bytes,
    );
    put(
        &mut s,
        "obf.recordizer.fragment.max_fragments_per_packet",
        o.recordizer.fragment.max_fragments_per_packet,
    );
    put(
        &mut s,
        "obf.anti_fingerprinting.enabled",
        o.anti_fingerprinting.enabled,
    );
    put(
        &mut s,
        "obf.anti_fingerprinting.add_jitter_to_handshake",
        o.anti_fingerprinting.add_jitter_to_handshake,
    );
    // QUIC masking is a UDP-only disguise; multipath stream-bonding is TCP-only — but BOTH
    // are emitted regardless of the current transport.
    //
    // They used to be written conditionally while the PARSER reads them unconditionally,
    // which made every save lossy: a UDP profile with hand-written `obf.multipath.*` (or
    // `perf.tcp.*` below) lost those lines the first time anyone pressed Save in the
    // panel, and the loss was invisible until the operator later switched
    // `bind.transport = tcp` and the profile came up on defaults instead of the tuning
    // they had written. The round-trip test did not catch it because its fixture only
    // carries keys matching its own transport. Writing everything costs a few lines in the
    // file and makes save idempotent for any input the parser accepts.
    // (Audit 2026-07-27, P5.)
    put(&mut s, "obf.quic.enabled", o.quic.enabled);
    put(&mut s, "obf.multipath.enabled", o.multipath.enabled);
    put(&mut s, "obf.multipath.max_streams", o.multipath.max_streams);
    put(&mut s, "obf.multipath.adaptive", o.multipath.adaptive);
    put(&mut s, "obf.awg.enabled", o.awg.enabled);
    put(&mut s, "obf.awg.jc", o.awg.jc);
    put(&mut s, "obf.awg.jmin", o.awg.jmin);
    put(&mut s, "obf.awg.jmax", o.awg.jmax);
    // performance
    let pf = &p.performance;
    // TCP socket tuning only applies to a TCP transport, but is emitted regardless — see
    // the note on obf.quic/obf.multipath above. (Audit 2026-07-27, P5.)
    put(&mut s, "perf.tcp.nodelay", pf.tcp.nodelay);
    put(&mut s, "perf.tcp.keepalive_secs", pf.tcp.keepalive_secs);
    put(&mut s, "perf.tcp.send_buffer_size", pf.tcp.send_buffer_size);
    put(&mut s, "perf.tcp.recv_buffer_size", pf.tcp.recv_buffer_size);
    put(&mut s, "perf.udp.send_buffer_size", pf.udp.send_buffer_size);
    if !pf.udp.recv_buffer_auto {
        put(&mut s, "perf.udp.recv_buffer_size", pf.udp.recv_buffer_size);
    }
    put(&mut s, "perf.tun.read_buffer_size", pf.tun.read_buffer_size);
    put(
        &mut s,
        "perf.connection.max_clients",
        pf.connection.max_clients,
    );
    put(
        &mut s,
        "perf.connection.handshake_timeout_secs",
        pf.connection.handshake_timeout_secs,
    );
    put(
        &mut s,
        "perf.connection.idle_timeout_secs",
        pf.connection.idle_timeout_secs,
    );
    put(
        &mut s,
        "perf.connection.new_session_rate_max",
        pf.connection.new_session_rate_max,
    );
    put(
        &mut s,
        "perf.connection.new_session_rate_window_secs",
        pf.connection.new_session_rate_window_secs,
    );
    s
}

fn profile_from(s: &Section) -> ProfileConfig {
    let base = baseline_profile();
    let mut p = base.clone();
    p.name = s.instance.clone().unwrap_or_else(|| "default".to_string());
    p.enabled = s.bool_or("enabled", true);
    p.roaming.enabled = s.bool_or("roaming.enabled", base.roaming.enabled);
    p.roaming.grace_secs = s.parse_or("roaming.grace_secs", base.roaming.grace_secs);
    p.roaming.max_orphaned = s.parse_or("roaming.max_orphaned", base.roaming.max_orphaned);
    p.roaming.max_orphan_bytes =
        s.parse_or("roaming.max_orphan_bytes", base.roaming.max_orphan_bytes);
    p.identity_key = s
        .get("identity_key")
        .filter(|k| !k.is_empty())
        .map(str::to_string);
    p.previous_names = s
        .all("acl.previous_name")
        .iter()
        .map(|v| v.to_string())
        .collect();
    // bind
    p.bind.address = s.str_or("bind.address", &base.bind.address).to_string();
    p.bind.port = s.parse_or("bind.port", base.bind.port);
    p.bind.transport = s.str_or("bind.transport", &base.bind.transport).to_string();
    // Extra listeners (#12): each `listen` line is one address:port [transport] spec.
    p.bind.listen = s.all("listen").iter().map(|l| l.to_string()).collect();
    // tun
    p.tun.ip_mode = s.parse_or("tun.ip_mode", base.tun.ip_mode);
    p.tun.name = s.str_or("tun.name", &base.tun.name).to_string();
    p.tun.address = s.str_or("tun.address", &base.tun.address).to_string();
    p.tun.ipv6_address = s
        .get("tun.ipv6_address")
        .filter(|value| !value.trim().is_empty())
        .map(str::to_string);
    if let Some(legacy_netmask) = s.get("tun.netmask") {
        log::warn!(
            "profile '{}': legacy tun.netmask = '{}' is ignored; pool.cidr is the single \
             source of the server and client subnet prefix. Remove tun.netmask from the config.",
            p.name,
            legacy_netmask
        );
    }
    p.tun.mtu = s.parse_or("tun.mtu", base.tun.mtu);
    p.tun.tx_queue_len = s.parse_or("tun.tx_queue_len", base.tun.tx_queue_len);
    p.tun.device_type = s
        .str_or("tun.device_type", &base.tun.device_type)
        .to_string();
    p.tun.queues = s.parse_or("tun.queues", base.tun.queues);
    // pool
    p.pool.cidr = s.str_or("pool.cidr", &base.pool.cidr).to_string();
    if s.contains_key("pool.exclude") {
        p.pool.exclude = s.list("pool.exclude");
    }
    p.pool.static_reservations = HashMap::new();
    for (name, v) in s.entries_with_prefix("pool.reservation.") {
        if !crate::util::is_valid_ident(name) {
            s.record_bad_value(format!(
                "{} invalid reservation username {name:?}",
                s.header()
            ));
            continue;
        }
        p.pool
            .static_reservations
            .insert(name.to_string(), v.to_string());
    }
    p.pool.ipv6.cidr = s
        .get("pool.ipv6.cidr")
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    if s.contains_key("pool.ipv6.exclude") {
        p.pool.ipv6.exclude = s.list("pool.ipv6.exclude");
    }
    p.pool.ipv6.static_reservations = HashMap::new();
    for (name, v) in s.entries_with_prefix("pool.ipv6.reservation.") {
        if !crate::util::is_valid_ident(name) {
            s.record_bad_value(format!(
                "{} invalid reservation username {name:?}",
                s.header()
            ));
            continue;
        }
        p.pool
            .ipv6
            .static_reservations
            .insert(name.to_string(), v.to_string());
    }
    // routing
    p.routing.client_to_client =
        s.bool_or("routing.client_to_client", base.routing.client_to_client);
    p.routing.peer_direct = s.bool_or("routing.peer_direct", base.routing.peer_direct);
    p.routing.peer_direct_lan = s.bool_or("routing.peer_direct_lan", base.routing.peer_direct_lan);
    p.routing.peer_direct_cipher = s.parse_or(
        "routing.peer_direct_cipher",
        base.routing.peer_direct_cipher,
    );
    p.routing.forward_private = s.bool_or("routing.forward_private", base.routing.forward_private);
    p.routing.nat.enabled = s.bool_or("routing.nat.enabled", base.routing.nat.enabled);
    p.routing.nat.interface = s
        .str_or("routing.nat.interface", &base.routing.nat.interface)
        .to_string();
    p.routing.ipv6.mode = s.parse_or("routing.ipv6.mode", base.routing.ipv6.mode);
    p.routing.ipv6.interface = s
        .str_or("routing.ipv6.interface", &base.routing.ipv6.interface)
        .to_string();
    p.routing.ipv6.ndp_proxy = s.parse_or("routing.ipv6.ndp_proxy", base.routing.ipv6.ndp_proxy);
    p.routing.ipv6.ndp_proxy_source = s
        .str_or(
            "routing.ipv6.ndp_proxy_source",
            &base.routing.ipv6.ndp_proxy_source,
        )
        .to_string();
    p.routing.ipv6.ndp_proxy_router = s.bool_or(
        "routing.ipv6.ndp_proxy_router",
        base.routing.ipv6.ndp_proxy_router,
    );
    p.routing.ipv6.ndp_proxy_override = s.bool_or(
        "routing.ipv6.ndp_proxy_override",
        base.routing.ipv6.ndp_proxy_override,
    );
    p.routing.ipv6.ndp_proxy_announce_interval_secs = s.parse_or(
        "routing.ipv6.ndp_proxy_announce_interval_secs",
        base.routing.ipv6.ndp_proxy_announce_interval_secs,
    );
    p.routing.ipv6.ndp_proxy_interface = s
        .str_or(
            "routing.ipv6.ndp_proxy_interface",
            &base.routing.ipv6.ndp_proxy_interface,
        )
        .to_string();
    p.routing.post_up = s
        .str_or("routing.post_up", &base.routing.post_up)
        .to_string();
    p.routing.post_down = s
        .str_or("routing.post_down", &base.routing.post_down)
        .to_string();
    p.routing.advertised_routes = routes_from(s);
    // DNS uses the effective TUN address unless the operator supplied a listener.
    p.dns.enabled = s.bool_or("dns.enabled", base.dns.enabled);
    p.dns.listen = s.str_or("dns.listen", &p.tun.address).to_string();
    p.dns.listen_ipv6 = s
        .get("dns.listen_ipv6")
        .filter(|value| !value.trim().is_empty())
        .map(str::to_string);
    p.dns.port = s.parse_or("dns.port", base.dns.port);
    if s.contains_key("dns.upstream") {
        p.dns.upstream = s.list("dns.upstream");
    }
    p.dns.upstream_protocol = s
        .str_or("dns.upstream_protocol", &base.dns.upstream_protocol)
        .to_string();
    p.dns.cache_size = s.parse_or("dns.cache_size", base.dns.cache_size);
    p.dns.timeout_secs = s.parse_or("dns.timeout_secs", base.dns.timeout_secs);
    if s.contains_key("dns.blocklist") {
        p.dns.blocklist = s.list("dns.blocklist");
    }
    if s.contains_key("dns.push_servers") {
        p.dns.push_servers = s.list("dns.push_servers");
    }
    // dhcp
    p.dhcp.enabled = s.bool_or("dhcp.enabled", base.dhcp.enabled);
    p.dhcp.listen = s.str_or("dhcp.listen", &base.dhcp.listen).to_string();
    p.dhcp.pool_start = s
        .get("dhcp.pool_start")
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    p.dhcp.pool_end = s
        .get("dhcp.pool_end")
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    p.dhcp.lease_time_secs = s.parse_or("dhcp.lease_time_secs", base.dhcp.lease_time_secs);
    p.dhcp.domain_name = s
        .str_or("dhcp.domain_name", &base.dhcp.domain_name)
        .to_string();
    // obfuscation
    let bo = &base.obfuscation;
    let o = &mut p.obfuscation;
    o.mode = s.str_or("obf.mode", &bo.mode).to_string();
    o.obfs_key = s.str_or("obf.obfs_key", &bo.obfs_key).to_string();
    o.fronting = s.str_or("obf.obfs_fronting", &bo.fronting).to_string();
    o.ws_host = if s.contains_key("obf.ws.host") {
        s.get("obf.ws.host")
            .filter(|value| !value.is_empty())
            .map(str::to_string)
    } else {
        bo.ws_host.clone()
    };
    o.tls.server_name = s
        .str_or("obf.tls.server_name", &bo.tls.server_name)
        .to_string();
    o.tls.reality_proxy.enabled = s.bool_or(
        "obf.tls.reality_proxy.enabled",
        bo.tls.reality_proxy.enabled,
    );
    o.tls.reality_proxy.target = s
        .str_or("obf.tls.reality_proxy.target", &bo.tls.reality_proxy.target)
        .to_string();
    o.tls.reality_proxy.target_port = s.parse_or(
        "obf.tls.reality_proxy.target_port",
        bo.tls.reality_proxy.target_port,
    );
    if s.contains_key("obf.tls.reality_proxy.short_ids") {
        o.tls.reality_proxy.short_ids = s.list("obf.tls.reality_proxy.short_ids");
    }
    o.tls.reality_proxy.real_tls = s.bool_or(
        "obf.tls.reality_proxy.real_tls",
        bo.tls.reality_proxy.real_tls,
    );
    o.tls.reality_proxy.handrolled = s.bool_or(
        "obf.tls.reality_proxy.handrolled",
        bo.tls.reality_proxy.handrolled,
    );
    o.tls.reality_proxy.peek_timeout_ms = s.parse_or(
        "obf.tls.reality_proxy.peek_timeout_ms",
        bo.tls.reality_proxy.peek_timeout_ms,
    );
    o.padding.enabled = s.bool_or("obf.padding.enabled", bo.padding.enabled);
    o.padding.min_bytes = s.parse_or("obf.padding.min_bytes", bo.padding.min_bytes);
    o.padding.max_bytes = s.parse_or("obf.padding.max_bytes", bo.padding.max_bytes);
    o.padding.randomize = s.bool_or("obf.padding.randomize", bo.padding.randomize);
    o.padding.probability = s.parse_or("obf.padding.probability", bo.padding.probability);
    o.fragmentation.enabled = s.bool_or("obf.fragmentation.enabled", bo.fragmentation.enabled);
    o.fragmentation.min_chunk_size = s.parse_or(
        "obf.fragmentation.min_chunk_size",
        bo.fragmentation.min_chunk_size,
    );
    o.fragmentation.max_chunk_size = s.parse_or(
        "obf.fragmentation.max_chunk_size",
        bo.fragmentation.max_chunk_size,
    );
    o.fragmentation.max_fragments_per_packet = s.parse_or(
        "obf.fragmentation.max_fragments_per_packet",
        bo.fragmentation.max_fragments_per_packet,
    );
    o.heartbeat.enabled = s.bool_or("obf.heartbeat.enabled", bo.heartbeat.enabled);
    o.heartbeat.interval_ms = s.parse_or("obf.heartbeat.interval_ms", bo.heartbeat.interval_ms);
    o.heartbeat.data_size_bytes = s.parse_or(
        "obf.heartbeat.data_size_bytes",
        bo.heartbeat.data_size_bytes,
    );
    o.heartbeat.jitter_ms = s.parse_or("obf.heartbeat.jitter_ms", bo.heartbeat.jitter_ms);
    o.traffic_normalization.enabled = s.bool_or(
        "obf.traffic_normalization.enabled",
        bo.traffic_normalization.enabled,
    );
    if s.contains_key("obf.traffic_normalization.round_sizes") {
        o.traffic_normalization.round_sizes = s
            .list("obf.traffic_normalization.round_sizes")
            .iter()
            .filter_map(|x| match x.parse() {
                Ok(size) => Some(size),
                Err(_) => {
                    s.record_bad_value(format!("{} obf.traffic_normalization.round_sizes contains an invalid integer {x:?}", s.header()));
                    None
                }
            })
            .collect();
    }
    o.traffic_shaping.enabled =
        s.bool_or("obf.traffic_shaping.enabled", bo.traffic_shaping.enabled);
    o.traffic_shaping.idle_gap_mean_ms = s.parse_or(
        "obf.traffic_shaping.idle_gap_mean_ms",
        bo.traffic_shaping.idle_gap_mean_ms,
    );
    o.traffic_shaping.idle_gap_min_ms = s.parse_or(
        "obf.traffic_shaping.idle_gap_min_ms",
        bo.traffic_shaping.idle_gap_min_ms,
    );
    o.traffic_shaping.idle_gap_max_ms = s.parse_or(
        "obf.traffic_shaping.idle_gap_max_ms",
        bo.traffic_shaping.idle_gap_max_ms,
    );
    o.traffic_shaping.budget_bytes_per_sec = s.parse_or(
        "obf.traffic_shaping.budget_bytes_per_sec",
        bo.traffic_shaping.budget_bytes_per_sec,
    );
    o.traffic_shaping.min_size =
        s.parse_or("obf.traffic_shaping.min_size", bo.traffic_shaping.min_size);
    o.traffic_shaping.max_size =
        s.parse_or("obf.traffic_shaping.max_size", bo.traffic_shaping.max_size);
    o.traffic_shaping.stealth =
        s.bool_or("obf.traffic_shaping.stealth", bo.traffic_shaping.stealth);
    o.traffic_shaping.stealth_rate_mbps = s.parse_or(
        "obf.traffic_shaping.stealth_rate_mbps",
        bo.traffic_shaping.stealth_rate_mbps,
    );
    o.recordizer.policy = s
        .get("obf.recordizer.policy")
        .unwrap_or(&bo.recordizer.policy)
        .to_string();
    o.recordizer.batch.mode = s
        .get("obf.recordizer.batch.mode")
        .unwrap_or(&bo.recordizer.batch.mode)
        .to_string();
    o.recordizer.batch.delay_min_ms = s.parse_or(
        "obf.recordizer.batch.delay_min_ms",
        bo.recordizer.batch.delay_min_ms,
    );
    o.recordizer.batch.delay_max_ms = s.parse_or(
        "obf.recordizer.batch.delay_max_ms",
        bo.recordizer.batch.delay_max_ms,
    );
    o.recordizer.batch.max_packets = s.parse_or(
        "obf.recordizer.batch.max_packets",
        bo.recordizer.batch.max_packets,
    );
    o.recordizer.batch.max_queue_bytes = s.parse_or(
        "obf.recordizer.batch.max_queue_bytes",
        bo.recordizer.batch.max_queue_bytes,
    );
    o.recordizer.record.max_payload_bytes = s.parse_or(
        "obf.recordizer.record.max_payload_bytes",
        bo.recordizer.record.max_payload_bytes,
    );
    o.recordizer.record.small_min_ratio = s.parse_or(
        "obf.recordizer.record.small_min_ratio",
        bo.recordizer.record.small_min_ratio,
    );
    o.recordizer.record.small_max_ratio = s.parse_or(
        "obf.recordizer.record.small_max_ratio",
        bo.recordizer.record.small_max_ratio,
    );
    o.recordizer.record.full_probability = s.parse_or(
        "obf.recordizer.record.full_probability",
        bo.recordizer.record.full_probability,
    );
    o.recordizer.record.full_probability_auto =
        !s.contains_key("obf.recordizer.record.full_probability");
    o.recordizer.fragment.enabled = s.bool_or(
        "obf.recordizer.fragment.enabled",
        bo.recordizer.fragment.enabled,
    );
    o.recordizer.fragment.reassembly_timeout_ms = s.parse_or(
        "obf.recordizer.fragment.reassembly_timeout_ms",
        bo.recordizer.fragment.reassembly_timeout_ms,
    );
    o.recordizer.fragment.max_inflight_packets = s.parse_or(
        "obf.recordizer.fragment.max_inflight_packets",
        bo.recordizer.fragment.max_inflight_packets,
    );
    o.recordizer.fragment.max_reassembly_bytes = s.parse_or(
        "obf.recordizer.fragment.max_reassembly_bytes",
        bo.recordizer.fragment.max_reassembly_bytes,
    );
    o.recordizer.fragment.max_fragments_per_packet = s.parse_or(
        "obf.recordizer.fragment.max_fragments_per_packet",
        bo.recordizer.fragment.max_fragments_per_packet,
    );
    o.anti_fingerprinting.enabled = s.bool_or(
        "obf.anti_fingerprinting.enabled",
        bo.anti_fingerprinting.enabled,
    );
    o.anti_fingerprinting.add_jitter_to_handshake = s.bool_or(
        "obf.anti_fingerprinting.add_jitter_to_handshake",
        bo.anti_fingerprinting.add_jitter_to_handshake,
    );
    o.quic.enabled = s.bool_or("obf.quic.enabled", bo.quic.enabled);
    o.multipath.enabled = s.bool_or("obf.multipath.enabled", bo.multipath.enabled);
    o.multipath.max_streams = s.parse_or("obf.multipath.max_streams", bo.multipath.max_streams);
    o.multipath.adaptive = s.bool_or("obf.multipath.adaptive", bo.multipath.adaptive);
    o.awg.enabled = s.bool_or("obf.awg.enabled", bo.awg.enabled);
    o.awg.jc = s.parse_or("obf.awg.jc", bo.awg.jc);
    o.awg.jmin = s.parse_or("obf.awg.jmin", bo.awg.jmin);
    o.awg.jmax = s.parse_or("obf.awg.jmax", bo.awg.jmax);
    o.awg.sanitize(&format!("profile '{}' obf.awg", p.name));
    // performance
    let bp = &base.performance;
    let pf = &mut p.performance;
    pf.tcp.nodelay = s.bool_or("perf.tcp.nodelay", bp.tcp.nodelay);
    pf.tcp.keepalive_secs = s.parse_or("perf.tcp.keepalive_secs", bp.tcp.keepalive_secs);
    pf.tcp.send_buffer_size = s.parse_or("perf.tcp.send_buffer_size", bp.tcp.send_buffer_size);
    pf.tcp.recv_buffer_size = s.parse_or("perf.tcp.recv_buffer_size", bp.tcp.recv_buffer_size);
    pf.udp.send_buffer_size = s.parse_or("perf.udp.send_buffer_size", bp.udp.send_buffer_size);
    pf.udp.recv_buffer_auto = s.get("perf.udp.recv_buffer_size").is_none();
    pf.udp.recv_buffer_size = s.parse_or("perf.udp.recv_buffer_size", bp.udp.recv_buffer_size);
    pf.tun.read_buffer_size = s.parse_or("perf.tun.read_buffer_size", bp.tun.read_buffer_size);
    pf.connection.max_clients =
        s.parse_or("perf.connection.max_clients", bp.connection.max_clients);
    pf.connection.handshake_timeout_secs = s.parse_or(
        "perf.connection.handshake_timeout_secs",
        bp.connection.handshake_timeout_secs,
    );
    pf.connection.idle_timeout_secs = s.parse_or(
        "perf.connection.idle_timeout_secs",
        bp.connection.idle_timeout_secs,
    );
    pf.connection.new_session_rate_max = s.parse_or(
        "perf.connection.new_session_rate_max",
        bp.connection.new_session_rate_max,
    );
    pf.connection.new_session_rate_window_secs = s.parse_or(
        "perf.connection.new_session_rate_window_secs",
        bp.connection.new_session_rate_window_secs,
    );
    p
}

#[cfg(test)]
mod route_line_tests {
    use super::parse_route_checked;

    #[test]
    fn good_lines_parse() {
        let r = parse_route_checked("172.16.20.0/24").unwrap();
        assert_eq!(r.cidr, "172.16.20.0/24");
        assert_eq!(r.gateway, None);
        assert_eq!(r.metric, None);

        let r = parse_route_checked("10.20.0.0/16 gateway=10.0.0.1 metric=50").unwrap();
        assert_eq!(r.cidr, "10.20.0.0/16");
        assert_eq!(r.gateway.as_deref(), Some("10.0.0.1"));
        assert_eq!(r.metric, Some(50));

        // explicit `cidr=` form
        assert_eq!(
            parse_route_checked("cidr=192.168.7.0/24").unwrap().cidr,
            "192.168.7.0/24"
        );
    }

    /// The exact line the panel emitted when the CIDR field was left empty and the
    /// subnet typed into `gateway` — it used to parse to an empty-cidr route and get
    /// pushed to clients, which silently dropped it. Now it is refused at load.
    #[test]
    fn empty_cidr_from_subnet_in_gateway_is_rejected() {
        assert!(parse_route_checked(" gateway=172.16.20.0/24 metric=100").is_err());
    }

    #[test]
    fn malformed_lines_are_rejected() {
        assert!(parse_route_checked("").is_err());
        assert!(parse_route_checked("172.16.20.0").is_err()); // no prefix
        assert!(parse_route_checked("172.16.20.0/33").is_err()); // bad prefix
        assert!(parse_route_checked("nonsense").is_err());
        // gateway must be a next-hop IP, never a subnet
        assert!(parse_route_checked("10.20.0.0/16 gateway=172.16.20.0/24").is_err());
        // Route and next-hop must use the same address family.
        assert!(parse_route_checked("2001:db8::/64 gateway=10.0.0.1").is_err());
        assert!(parse_route_checked("10.0.0.0/8 gateway=fd00::1").is_err());
    }
}

/// Validate a pushed route, preserving an explanation for strict config callers.
fn parse_route_checked(line: &str) -> Result<PushedRoute, String> {
    let r = parse_route(line)?;
    if !crate::util::is_valid_cidr(&r.cidr) {
        return Err("missing or invalid CIDR; expected <cidr> [gateway=<ip>] [metric=<n>]".into());
    }
    if let Some(gw) = &r.gateway {
        if !crate::util::is_valid_gateway(gw) {
            return Err("gateway must be a bare IP address, not a subnet".into());
        }
        let route_family = r
            .cidr
            .split_once('/')
            .and_then(|(address, _)| address.trim().parse::<std::net::IpAddr>().ok());
        let gateway_family = gw.trim().parse::<std::net::IpAddr>().ok();
        if !matches!(
            (route_family, gateway_family),
            (Some(std::net::IpAddr::V4(_)), Some(std::net::IpAddr::V4(_)))
                | (Some(std::net::IpAddr::V6(_)), Some(std::net::IpAddr::V6(_)))
        ) {
            return Err("CIDR and gateway use different address families".into());
        }
    }
    Ok(r)
}

/// Parse route options without dropping unknown, duplicate or malformed values.
fn parse_route(line: &str) -> Result<PushedRoute, String> {
    let mut r = PushedRoute::default();
    // Description is the final option and consumes the remainder. Match an option
    // boundary, so `notdesc=` or `gateway=...desc=` cannot hide malformed input.
    let description = line.match_indices("desc=").find(|(i, _)| {
        *i == 0
            || line[..*i]
                .chars()
                .next_back()
                .is_some_and(char::is_whitespace)
    });
    let head = if let Some((i, _)) = description {
        r.description = Some(line[i + "desc=".len()..].trim().to_string());
        &line[..i]
    } else {
        line
    };
    let mut seen = std::collections::HashSet::new();
    for (i, tok) in head.split_whitespace().enumerate() {
        let (key, value) = if i == 0 && !tok.contains('=') {
            ("cidr", tok)
        } else {
            tok.split_once('=')
                .ok_or_else(|| format!("unexpected route token {tok:?}"))?
        };
        if !seen.insert(key) {
            return Err(format!("duplicate route option {key:?}"));
        }
        match key {
            "cidr" => r.cidr = value.to_string(),
            "gateway" => r.gateway = Some(value.to_string()),
            "metric" => {
                r.metric = Some(value.parse().map_err(|_| {
                    format!("invalid route metric {value:?}; expected 0..=4294967295")
                })?)
            }
            _ => return Err(format!("unknown route option {key:?}")),
        }
    }
    Ok(r)
}

/// Preserve parse failures in the document's findings, so every strict entry
/// point (startup, reload, panel and users-file loading) rejects the same input.
fn routes_from(s: &Section) -> Vec<PushedRoute> {
    s.all("route")
        .into_iter()
        .filter_map(|line| {
            let parsed = parse_route_checked(line).and_then(|mut route| {
                if s.kind == "user" && route.description.is_some() {
                    Err("desc is supported only for profile routes".to_string())
                } else {
                    if route.description.as_deref() == Some("") {
                        route.description = None;
                    }
                    Ok(route)
                }
            });
            match parsed {
                Ok(route) => Some(route),
                Err(error) => {
                    s.record_bad_value(format!("{} invalid route {line:?}: {error}", s.header()));
                    None
                }
            }
        })
        .collect()
}

// =============================== UsersDb (file) ==============================

impl UsersDb {
    /// Parse the standalone user database from flat INI (`[user:*]`/`[group:*]`).
    pub fn from_ini(doc: &IniDoc) -> UsersDb {
        // De-duplicate by username, keeping the FIRST occurrence (which is what find_user /
        // auth already select). A hand-edited file with two `[user:alice]` blocks otherwise
        // kept a shadow entry that re-emitted on save and lingered indefinitely. First-wins
        // matches the lookup semantics, so this only drops the never-consulted copy. (L7)
        let mut seen = std::collections::HashSet::new();
        let mut db = UsersDb {
            users: doc
                .sections_of("user")
                .map(user_from)
                .filter(|u| !u.username.is_empty())
                .filter(|u| seen.insert(u.username.clone()))
                .collect(),
            ..Default::default()
        };
        for g in doc.sections_of("group") {
            if let Some(name) = &g.instance {
                db.groups.insert(name.clone(), group_from(g));
            }
        }
        db
    }

    pub fn to_ini_string(&self) -> String {
        let mut doc = IniDoc::new();
        for u in &self.users {
            doc.push(user_to(u));
        }
        let mut groups: Vec<_> = self.groups.iter().collect();
        groups.sort_unstable_by_key(|(name, _)| *name);
        for (name, g) in groups {
            doc.push(group_to(name, g));
        }
        doc.to_string()
    }
}

fn user_to(u: &UserEntry) -> Section {
    let mut s = Section::new("user", Some(u.username.clone()));
    put_str(&mut s, "password_hash", &u.password_hash);
    if let Some(e) = &u.password_enc {
        put_str(&mut s, "password_enc", e);
    }
    if let Some(ip) = &u.static_ip {
        put_str(&mut s, "static_ip", ip);
    }
    if let Some(ip) = &u.static_ipv6 {
        put_str(&mut s, "static_ipv6", ip);
    }
    put(&mut s, "enabled", u.enabled);
    if u.peer_direct_disabled {
        put(&mut s, "peer_direct_disabled", true);
    }
    if let Some(schedule) = &u.access_schedule {
        let value =
            serde_json::to_string(schedule).expect("access schedule contains only JSON primitives");
        put_str(&mut s, "access_schedule", &value);
    }
    put_list(&mut s, "allowed_networks", &u.allowed_networks);
    if let Some(g) = &u.group {
        put_str(&mut s, "group", g);
    }
    if u.max_sessions > 0 {
        put(&mut s, "max_sessions", u.max_sessions);
    }
    if u.data_limit_gb > 0 {
        put(&mut s, "data_limit_gb", u.data_limit_gb);
    }
    if let Some(created_at) = u.created_at {
        put(&mut s, "created_at", created_at);
    }
    if let Some(id) = &u.usage_id {
        put(&mut s, "usage_id", id);
    }
    if let Some(exp) = u.expire_at {
        put(&mut s, "expire_at", exp);
    }
    put_list(&mut s, "profiles", &u.profiles);
    if u.bandwidth.limit_mbps > 0 || u.bandwidth.burst_mbps > 0 {
        put(&mut s, "bandwidth.limit_mbps", u.bandwidth.limit_mbps);
        put(&mut s, "bandwidth.burst_mbps", u.bandwidth.burst_mbps);
    }
    let mut metadata: Vec<_> = u.metadata.iter().collect();
    metadata.sort_unstable_by_key(|(name, _)| *name);
    for (k, v) in metadata {
        put_str(&mut s, &format!("metadata.{}", k), v);
    }
    for r in &u.routes {
        let mut line = r.cidr.clone();
        if let Some(gw) = &r.gateway {
            line.push_str(&format!(" gateway={}", gw));
        }
        if let Some(m) = r.metric {
            line.push_str(&format!(" metric={}", m));
        }
        put_str(&mut s, "route", &line);
    }
    put_list(&mut s, "client_subnet", &u.client_subnets);
    s
}

fn access_schedule_from(s: &Section) -> Option<crate::config::users::AccessSchedule> {
    use crate::config::users::AccessSchedule;
    let values = s.all("access_schedule");
    match values.as_slice() {
        [] => None,
        [value] => {
            if let Ok(policy) = serde_json::from_str::<AccessSchedule>(value) {
                if policy.validate().is_ok() {
                    return Some(policy);
                }
            }
            invalid_schedule(s)
        }
        _ => invalid_schedule(s),
    }
}

fn invalid_schedule(s: &Section) -> Option<crate::config::users::AccessSchedule> {
    s.record_bad_value("invalid or repeated access_schedule".to_string());
    // Even non-strict readers must never turn malformed restrictions into unrestricted access.
    Some(
        serde_json::from_str(
            r#"{"mode":"allow","utc_offset_minutes":0,"windows":[],"disconnect_active":true}"#,
        )
        .expect("deny-all sentinel"),
    )
}

fn user_from(s: &Section) -> UserEntry {
    let mut metadata = HashMap::new();
    for (name, v) in s.entries_with_prefix("metadata.") {
        metadata.insert(name.to_string(), v.to_string());
    }
    let routes = routes_from(s)
        .into_iter()
        .map(|r| UserRoute {
            cidr: r.cidr,
            gateway: r.gateway,
            metric: r.metric,
        })
        .collect();
    UserEntry {
        username: s.instance.clone().unwrap_or_default(),
        created_at: opt_parse(s, "created_at"),
        usage_id: s.get("usage_id").map(str::to_owned),
        password_hash: s.str_or("password_hash", "").to_string(),
        password_enc: s
            .get("password_enc")
            .filter(|v| !v.is_empty())
            .map(str::to_string),
        static_ip: s
            .get("static_ip")
            .filter(|v| !v.is_empty())
            .map(str::to_string),
        static_ipv6: s
            .get("static_ipv6")
            .filter(|v| !v.is_empty())
            .map(str::to_string),
        enabled: s.bool_or("enabled", true),
        peer_direct_disabled: s.bool_or("peer_direct_disabled", false),
        access_schedule: access_schedule_from(s),
        allowed_networks: s.list("allowed_networks"),
        group: s.get("group").filter(|v| !v.is_empty()).map(str::to_string),
        max_sessions: s.parse_or("max_sessions", 0),
        data_limit_gb: s.parse_or("data_limit_gb", 0),
        // opt_parse warns on an unparseable value instead of silently treating a typo'd
        // date as "never expires" (the old silent .parse().ok()).
        expire_at: opt_parse(s, "expire_at"),
        profiles: s.list("profiles"),
        bandwidth: BandwidthLimit {
            limit_mbps: s.parse_or("bandwidth.limit_mbps", 0),
            burst_mbps: s.parse_or("bandwidth.burst_mbps", 0),
        },
        metadata,
        routes,
        client_subnets: s.list("client_subnet"),
    }
}

fn group_to(name: &str, g: &GroupTemplate) -> Section {
    let mut s = Section::new("group", Some(name.to_string()));
    if let Some(v) = g.bandwidth_limit_mbps {
        put(&mut s, "bandwidth_limit_mbps", v);
    }
    if let Some(v) = g.max_sessions {
        put(&mut s, "max_sessions", v);
    }
    if let Some(v) = &g.allowed_networks {
        put_list(&mut s, "allowed_networks", v);
    }
    s
}

/// Parse an optional numeric key, warning (not silently dropping) on a bad value —
/// consistent with `parse_or`, which also logs. (audit 1.5)
fn opt_parse<T: std::str::FromStr>(s: &Section, key: &str) -> Option<T> {
    let v = s.get(key)?;
    match v.parse() {
        Ok(x) => Some(x),
        Err(_) => {
            log::warn!("config: ignoring unparseable value {v:?} for '{key}'");
            // Record it like parse_or/bool_or so `check-config` fails on it. `opt_parse`
            // reads `expire_at` (account expiry) and group limits — a bad value here is
            // fail-open ("never expires" / "unlimited"), and without this it went unseen
            // by check-config, defeating the S-15 mechanism for exactly the fields where
            // fail-open matters most. (M5)
            s.record_bad_value(format!(
                "key '{key}' has an unparsable value {v:?} — the default was used (this may be \
                 fail-open, e.g. no expiry / no limit)"
            ));
            None
        }
    }
}

fn group_from(s: &Section) -> GroupTemplate {
    GroupTemplate {
        bandwidth_limit_mbps: opt_parse(s, "bandwidth_limit_mbps"),
        max_sessions: opt_parse(s, "max_sessions"),
        allowed_networks: if s.contains_key("allowed_networks") {
            Some(s.list("allowed_networks"))
        } else {
            None
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_mode_is_explicit_and_round_trips_without_rewriting_profile_flags() {
        let profile = "[profile:main]\nrouting.client_to_client = true\nrouting.forward_private = true\nrouting.nat.enabled = true\n";
        let legacy = crate::config::parse_server_config(profile).unwrap();
        assert_eq!(legacy.firewall, FirewallMode::Managed);
        assert!(!legacy.to_ini_string().contains("[server]"));
        let ini = format!("[server]\nfirewall = ExTeRnAl\n{profile}");
        let config = crate::config::parse_server_config(&ini).unwrap();
        assert_eq!(config.firewall, FirewallMode::External);
        let value = serde_json::to_value(&config).unwrap();
        assert_eq!(value["firewall"], "external");
        let from_form = crate::config::decode_server_form(value).unwrap();
        let reread = crate::config::parse_server_config(&from_form.to_ini_string()).unwrap();
        assert_eq!(reread.firewall, FirewallMode::External);
        let routing = &reread.profiles[0].routing;
        assert!(routing.client_to_client && routing.forward_private && routing.nat.enabled);
        let managed =
            crate::config::parse_server_config(&ini.replace("ExTeRnAl", "managed")).unwrap();
        assert_eq!(managed.firewall, FirewallMode::Managed);
    }

    #[test]
    fn firewall_mode_rejects_empty_unknown_duplicate_and_profile_scoped_values() {
        for header in [
            "[server]\nfirewall = \n",
            "[server]\nfirewall = automatic\n",
            "[server]\nfirewall = external\nfirewall = managed\n",
            "[server]\nfirewall = external\n[server]\nfirewall = managed\n",
            "[server:main]\nfirewall = external\n",
        ] {
            assert!(
                crate::config::parse_server_config(&format!("{header}[profile:main]\n")).is_err()
            );
        }
        assert!(
            crate::config::parse_server_config("[profile:main]\nfirewall = external\n").is_err()
        );
    }

    #[test]
    fn profile_isolation_is_opt_in_and_policy_round_trips() {
        let profiles = "[profile:office]\n[profile:backup]\n";
        for header in ["", "[server]\n", "[server]\nisolate_profiles = false\n"] {
            let legacy =
                crate::config::parse_server_config(&format!("{header}{profiles}")).unwrap();
            assert!(!legacy.isolate_profiles);
            assert!(!legacy.to_ini_string().contains("isolate_profiles"));
            let legacy_form =
                crate::config::decode_server_form(serde_json::to_value(&legacy).unwrap()).unwrap();
            assert!(!legacy_form.isolate_profiles);
        }
        let legacy_json: ServerConfig = serde_json::from_str("{}").unwrap();
        assert!(!legacy_json.isolate_profiles);
        let ini = format!("[server]\nisolate_profiles = true\ninter_profile_allow = office/alice <-> backup/bob\n{profiles}");
        let config = crate::config::parse_server_config(&ini).unwrap();
        assert!(config.isolate_profiles);
        let config =
            crate::config::decode_server_form(serde_json::to_value(config).unwrap()).unwrap();
        let reread = crate::config::parse_server_config(&config.to_ini_string()).unwrap();
        assert!(reread.isolate_profiles);
        assert_eq!(reread.inter_profile_allow, ["office/alice <-> backup/bob"]);
        assert!(reread
            .ensure_inter_profile_account_unreferenced("alice")
            .is_err());
        assert!(reread
            .ensure_inter_profile_account_unreferenced("bob")
            .is_err());
        assert!(reread
            .ensure_inter_profile_account_unreferenced("al")
            .is_ok());
        for bad in [
            "isolate_profiles = maybe",
            "isolate_profiles = true\nisolate_profiles = false",
            "inter_profile_allow = office/alice",
            "inter_profile_allow = office/alice <-> office/bob",
            "inter_profile_allow = office/alice <-> missing/bob",
            "inter_profile_allow = office/alice <-> backup/bob\ninter_profile_allow = backup/bob <-> office/alice",
        ] {
            assert!(crate::config::parse_server_config(&format!("[server]\n{bad}\n{profiles}")).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn inline_user_creation_date_survives_server_ini_and_json_round_trips() {
        let mut config =
            crate::config::parse_server_config("[profile:tcp]\nbind.port=443\n").unwrap();
        config.auth.users = vec![
            UserEntry {
                username: "old".into(),
                ..Default::default()
            },
            UserEntry {
                username: "new".into(),
                created_at: Some(1_793_531_495),
                ..Default::default()
            },
        ];
        let ini = config.to_ini_string();
        let restored = crate::config::parse_server_config(&ini).unwrap();
        assert_eq!(restored.auth.users[0].created_at, None);
        assert_eq!(restored.auth.users[1].created_at, Some(1_793_531_495));
        let json = serde_json::to_value(&restored).unwrap();
        let json_restored: ServerConfig = serde_json::from_value(json).unwrap();
        assert_eq!(json_restored.auth.users[1].created_at, Some(1_793_531_495));
    }

    #[test]
    fn websocket_host_clears_and_round_trips_independently_of_sni() {
        let raw =
            "[profile:custom]\nobf.mode=obfs\nobf.ws.host=front.example\nobf.tls.server_name=!\n\
                   [profile:cleared]\nobf.ws.host=\nobf.tls.server_name=!\n\
                   [profile:explicit]\nobf.ws.host=2001:db8::5\nobf.tls.server_name=!\n";
        let (original, findings) = crate::config::parse_server_config_reporting(raw).unwrap();
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(
            original.profiles[0].obfuscation.ws_host.as_deref(),
            Some("front.example")
        );
        assert_eq!(original.profiles[1].obfuscation.ws_host, None);
        assert_eq!(
            original.profiles[2].obfuscation.ws_host.as_deref(),
            Some("2001:db8::5")
        );
        let saved = original.to_ini_string();
        let restored = crate::config::parse_server_config(&saved).unwrap();
        for (before, after) in original.profiles.iter().zip(&restored.profiles) {
            assert_eq!(before.obfuscation.ws_host, after.obfuscation.ws_host);
            assert_eq!(after.obfuscation.tls.server_name, "!");
        }
    }

    #[test]
    fn ipv6_flat_ini_round_trips_without_becoming_a_json_config() {
        let source = r#"
[profile:v6]
tun.ip_mode = dual
tun.address = 10.9.0.1
tun.ipv6_address = fd71:e1:1234:1::1
tun.mtu = 1400
pool.cidr = 10.9.0.0/24
pool.ipv6.cidr = fd71:e1:1234:1::/64
pool.ipv6.exclude = fd71:e1:1234:1::10
pool.ipv6.reservation.alice = fd71:e1:1234:1::50
routing.ipv6.mode = nat66
routing.ipv6.interface = eth0
routing.ipv6.ndp_proxy = off
routing.ipv6.ndp_proxy_interface = eth1
dns.listen_ipv6 = fd71:e1:1234:1::1
dns.push_servers = 10.9.0.1, fd71:e1:1234:1::1
dns.upstream = 1.1.1.1, 2606:4700:4700::1111
route = 2001:db8:100::/48 gateway=fd71:e1:1234:1::1 metric=10

[user:alice]
password_hash = x
static_ip = 10.9.0.50
static_ipv6 = fd71:e1:1234:1::50
allowed_networks = 10.0.0.0/8, 2001:db8:200::/48
client_subnet = 192.168.50.0/24, 2001:db8:300::/56
route = 2001:db8:400::/48 gateway=fd71:e1:1234:1::1 metric=20
"#;
        let original = crate::config::parse_server_config(source).unwrap();
        let profile = &original.profiles[0];
        assert_eq!(profile.tun.ip_mode, IpMode::Dual);
        assert_eq!(
            profile.tun.ipv6_address.as_deref(),
            Some("fd71:e1:1234:1::1")
        );
        assert_eq!(profile.routing.ipv6.mode, Ipv6RoutingMode::Nat66);
        assert_eq!(profile.routing.ipv6.ndp_proxy, Ipv6NdpProxyMode::Off);
        assert_eq!(profile.routing.ipv6.ndp_proxy_interface, "eth1");
        assert_eq!(profile.routing.advertised_routes.len(), 1);
        assert_eq!(
            original.auth.users[0].static_ipv6.as_deref(),
            Some("fd71:e1:1234:1::50")
        );

        let serialized = original.to_ini_string();
        assert!(serialized.contains("tun.ip_mode = dual"));
        assert!(serialized.contains("pool.ipv6.cidr = fd71:e1:1234:1::/64"));
        assert!(serialized.contains("static_ipv6 = fd71:e1:1234:1::50"));
        let reparsed = crate::config::parse_server_config(&serialized).unwrap();
        assert_eq!(
            serde_json::to_value(&original).unwrap(),
            serde_json::to_value(&reparsed).unwrap()
        );
    }

    #[test]
    fn required_ndp_proxy_ini_is_valid_and_round_trips() {
        let source = r#"
[profile:on-link-v6]
tun.ip_mode = ipv6
tun.ipv6_address = 2001:db8:1200:10::1
tun.mtu = 1280
pool.ipv6.cidr = 2001:db8:1200:10::/64
routing.ipv6.mode = route
routing.ipv6.interface = ens3
routing.ipv6.ndp_proxy = required
routing.ipv6.ndp_proxy_interface = ens3
routing.ipv6.ndp_proxy_source = 2001:db8:1200::1
routing.ipv6.ndp_proxy_router = true
routing.ipv6.ndp_proxy_override = true
routing.ipv6.ndp_proxy_announce_interval_secs = 60
"#;
        for mode in ["route", "manual"] {
            let original = crate::config::parse_server_config(
                &source.replace("mode = route", &format!("mode = {mode}")),
            )
            .unwrap();
            let profile = &original.profiles[0];
            assert_eq!(profile.routing.ipv6.ndp_proxy, Ipv6NdpProxyMode::Required);
            assert_eq!(profile.routing.ipv6.ndp_proxy_interface, "ens3");
            assert_eq!(profile.routing.ipv6.ndp_proxy_source, "2001:db8:1200::1");
            assert!(
                profile.routing.ipv6.ndp_proxy_router && profile.routing.ipv6.ndp_proxy_override
            );
            assert_eq!(profile.routing.ipv6.ndp_proxy_announce_interval_secs, 60);
            crate::config::server::validate_ipv6_profile(profile).unwrap();

            assert_eq!(profile.routing.ipv6.mode.to_string(), mode);
            let api_json = serde_json::to_value(&original).unwrap();
            let from_api: ServerConfig = serde_json::from_value(api_json).unwrap();
            assert_eq!(
                from_api.profiles[0].routing.ipv6.mode,
                profile.routing.ipv6.mode
            );
            let serialized = original.to_ini_string();
            assert!(serialized.contains(&format!("routing.ipv6.mode = {mode}")));
            assert!(serialized.contains("routing.ipv6.ndp_proxy = required"));
            assert!(serialized.contains("routing.ipv6.ndp_proxy_interface = ens3"));
            let reparsed = crate::config::parse_server_config(&serialized).unwrap();
            assert_eq!(
                serde_json::to_value(&original).unwrap(),
                serde_json::to_value(&reparsed).unwrap()
            );
        }
    }

    #[test]
    fn ndp_policy_validation_rejects_unsafe_values_only_when_active() {
        let mut profile = ProfileConfig::default();
        profile.tun.ip_mode = IpMode::Ipv6;
        profile.tun.mtu = 1280;
        profile.tun.ipv6_address = Some("2001:db8::1".into());
        profile.pool.ipv6.cidr = "2001:db8::/64".into();
        profile.routing.ipv6.mode = Ipv6RoutingMode::Manual;
        profile.routing.ipv6.ndp_proxy = Ipv6NdpProxyMode::Required;
        for source in ["", "auto", "fe80::1", "2001:db8::2"] {
            profile.routing.ipv6.ndp_proxy_source = source.into();
            crate::config::server::validate_ipv6_profile(&profile).unwrap();
        }
        for source in [
            "::",
            "::1",
            "ff02::1",
            "::ffff:192.0.2.1",
            "fe80::1%ens3",
            "not-an-ip",
        ] {
            profile.routing.ipv6.ndp_proxy_source = source.into();
            assert!(crate::config::server::validate_ipv6_profile(&profile)
                .unwrap_err()
                .contains("ndp_proxy_source"));
        }
        profile.routing.ipv6.ndp_proxy_source.clear();
        for interval in [0, 10, 60, 86_400] {
            profile.routing.ipv6.ndp_proxy_announce_interval_secs = interval;
            crate::config::server::validate_ipv6_profile(&profile).unwrap();
        }
        for interval in [1, 9, 86_401, u64::MAX] {
            profile.routing.ipv6.ndp_proxy_announce_interval_secs = interval;
            assert!(crate::config::server::validate_ipv6_profile(&profile)
                .unwrap_err()
                .contains("announce_interval"));
        }
        profile.routing.ipv6.ndp_proxy = Ipv6NdpProxyMode::Off;
        crate::config::server::validate_ipv6_profile(&profile).unwrap();
    }

    #[test]
    fn omitted_roaming_switch_stays_off_for_upgrade_compatibility() {
        let cfg = crate::config::parse_server_config(
            "[profile:edge]\n\
             bind.transport = udp\n\
             obf.mode = fake-tls\n",
        )
        .unwrap();
        let roaming = &cfg.profiles[0].roaming;
        assert!(!roaming.enabled);
        assert_eq!(roaming.grace_secs, 30);
        assert_eq!(roaming.max_orphaned, 256);
        assert_eq!(roaming.max_orphan_bytes, 64 * 1024 * 1024);
    }

    #[test]
    fn invalid_ipv6_mode_is_reported_instead_of_falling_back_silently() {
        let (_, findings) = crate::config::parse_server_config_reporting(
            "[profile:x]\ntun.ip_mode = duall\nrouting.ipv6.mode = nat6\n",
        )
        .unwrap();
        let all = findings.join("\n");
        assert!(all.contains("tun.ip_mode"), "{all}");
        assert!(all.contains("routing.ipv6.mode"), "{all}");
    }

    /// An advertised-route `description` must survive parse → serialize → parse. It
    /// used to be DROPPED by the serializer, so any structured save from the panel
    /// silently destroyed a hand-written note. `desc=` is last and takes the rest of
    /// the line, so multi-word descriptions (and `=` inside them) round-trip too.
    #[test]
    fn route_description_round_trips() {
        let r = parse_route("10.0.0.0/8 gateway=10.0.0.1 metric=50 desc=office LAN (a=b)").unwrap();
        assert_eq!(r.cidr, "10.0.0.0/8");
        assert_eq!(r.gateway.as_deref(), Some("10.0.0.1"));
        assert_eq!(r.metric, Some(50));
        assert_eq!(r.description.as_deref(), Some("office LAN (a=b)"));

        // A route with no description stays clean (no stray `desc=`).
        let plain = parse_route("192.168.0.0/24").unwrap();
        assert_eq!(plain.cidr, "192.168.0.0/24");
        assert!(plain.description.is_none());
    }

    #[test]
    fn peer_direct_requires_explicit_server_opt_in_and_round_trips() {
        let legacy = "[profile:pair]\nrouting.client_to_client = true\n";
        let old = crate::config::parse_server_config(legacy).unwrap();
        assert!(!old.profiles[0].routing.peer_direct);
        assert!(!old.to_ini_string().contains("routing.peer_direct"));
        let configured =
            crate::config::parse_server_config(&format!("{legacy}routing.peer_direct = true\n"))
                .unwrap();
        let saved = configured.to_ini_string();
        assert!(saved.contains("routing.peer_direct = true"));
        assert!(
            crate::config::parse_server_config(&saved).unwrap().profiles[0]
                .routing
                .peer_direct
        );
        let (_, warnings) = crate::config::parse_server_config_reporting(&format!(
            "{legacy}routing.peer_direct = invalid\n"
        ))
        .unwrap();
        assert!(!warnings.is_empty());
    }

    #[test]
    fn server_round_trip_preserves_fields() {
        // Parse a custom-values INI config, then serialize → re-parse and assert
        // the two are structurally identical (lossless round-trip).
        let ini_src = r#"
            [auth]
            require_client_key_proof = true
            bind_static_to_session = false

            [profile:edge]
            bind.address = 192.168.1.1
            bind.port = 8443
            bind.transport = udp
            roaming.enabled = true
            roaming.grace_secs = 45
            roaming.max_orphaned = 128
            roaming.max_orphan_bytes = 134217728
            tun.name = tun1
            tun.address = 10.1.0.1
            tun.mtu = 1400
            pool.cidr = 10.1.0.0/16
            pool.exclude = 10.1.0.1
            pool.reservation.bob = 10.1.0.100
            dns.enabled = true
            dns.upstream = 9.9.9.9
            dns.blocklist = ads.com
            routing.nat.enabled = true
            routing.nat.interface = eth1
            route = 10.20.0.0/16 gateway=10.1.0.1 metric=50
            obf.cipher = aes-256-gcm
            obf.mode = obfs
            obf.obfs_key = shared-secret
            obf.padding.min_bytes = 64
            obf.padding.max_bytes = 1024

            [logging]
            level = debug
            time_format = rfc3339
        "#;
        let orig = crate::config::parse_server_config(ini_src).unwrap();
        let ini = orig.to_ini_string();
        assert!(
            !ini.contains("tun.netmask"),
            "legacy tun.netmask must not be serialized again"
        );
        let doc = IniDoc::parse(&ini).unwrap();
        let back = ServerConfig::from_ini(&doc).unwrap();

        // Lossless round-trip: orig and back must be structurally identical.
        // (Comparing serde_json::Value covers every field at once and is
        // map-order independent. The only intentionally-dropped field is an
        // advertised-route `description`, which the fixture doesn't set.)
        let a = serde_json::to_value(&orig).unwrap();
        let b = serde_json::to_value(&back).unwrap();
        assert_eq!(a, b, "INI round-trip changed the config");

        // Spot-check a representative set of explicitly-set values.
        let p = &back.profiles[0];
        assert_eq!(p.name, "edge");
        assert_eq!(p.bind.port, 8443);
        assert_eq!(p.bind.transport, "udp");
        assert!(p.roaming.enabled);
        assert_eq!(p.roaming.grace_secs, 45);
        assert_eq!(p.roaming.max_orphaned, 128);
        assert_eq!(p.roaming.max_orphan_bytes, 134_217_728);
        assert_eq!(p.pool.cidr, "10.1.0.0/16");
        assert_eq!(p.pool.static_reservations.get("bob").unwrap(), "10.1.0.100");
        assert_eq!(p.dns.upstream, vec!["9.9.9.9"]);
        assert!(p.routing.nat.enabled);
        assert_eq!(
            p.routing.advertised_routes[0].gateway.as_deref(),
            Some("10.1.0.1")
        );
        assert_eq!(p.routing.advertised_routes[0].metric, Some(50));
        assert_eq!(p.obfuscation.mode, "obfs");
        // obfs fronting defaults to "websocket" and survives the INI round-trip.
        assert_eq!(p.obfuscation.fronting, "websocket");
        assert_eq!(p.obfuscation.padding.max_bytes, 1024);
        assert!(back.auth.require_client_key_proof);
        // H-1 flag must survive the INI round-trip (regression guard: the flat-INI
        // auth codec must read AND write bind_static_to_session, not just the serde
        // default — a non-default `false` has to be honored, not silently forced on).
        assert!(!back.auth.bind_static_to_session);
        assert_eq!(back.logging.level, "debug");
        // Same class of bug as bind_static_to_session above: the codec must WRITE
        // time_format, not only read it. Without logging_to emitting the key, a
        // panel "Save to Disk" would silently reset the user's choice to datetime.
        assert_eq!(back.logging.time_format, "rfc3339");
    }

    #[test]
    fn legacy_tun_netmask_is_read_but_ignored_and_not_written() {
        let src = "\
[profile:legacy]\n\
tun.address = 10.20.0.1\n\
tun.netmask = 255.255.255.0\n\
pool.cidr = 10.20.0.0/16\n";
        let cfg = crate::config::parse_server_config(src).expect("legacy key must still parse");
        let profile = &cfg.profiles[0];
        assert_eq!(profile.pool.cidr, "10.20.0.0/16");
        assert_eq!(pool_subnet(&profile.pool.cidr).unwrap().prefix, 16);

        let json = serde_json::to_value(profile).unwrap();
        assert!(json["tun"].get("netmask").is_none());
        assert!(!cfg.to_ini_string().contains("tun.netmask"));
    }

    /// Saving must not drop keys that belong to the OTHER transport.
    ///
    /// The serializer emitted `obf.multipath.*` / `perf.tcp.*` only for TCP and
    /// `obf.quic.*` only for UDP, while the parser reads all of them unconditionally — so
    /// a UDP profile carrying hand-written multipath/TCP tuning lost it on the first panel
    /// save, and nobody noticed until the transport was switched later.
    /// (Audit 2026-07-27, P5.)
    #[test]
    fn saving_preserves_keys_of_the_other_transport() {
        let src = "\
[profile:udpone]
bind.transport = udp
obf.multipath.max_streams = 6
obf.multipath.enabled = true
perf.tcp.keepalive_secs = 77
obf.quic.enabled = true
";
        let cfg = crate::config::parse_server_config(src).expect("parses");
        let p = &cfg.profiles[0];
        assert_eq!(p.obfuscation.multipath.max_streams, 6);
        assert_eq!(p.performance.tcp.keepalive_secs, 77);

        // Round-trip through the serializer the panel uses.
        let out = cfg.to_ini_string();
        for token in [
            "obf.multipath.max_streams = 6",
            "perf.tcp.keepalive_secs = 77",
            "obf.quic.enabled = true",
        ] {
            assert!(
                out.contains(token),
                "save dropped {token:?} on a UDP profile\n--- out ---\n{out}"
            );
        }
        let back = crate::config::parse_server_config(&out).expect("re-parses");
        let bp = &back.profiles[0];
        assert_eq!(bp.obfuscation.multipath.max_streams, 6);
        assert_eq!(bp.performance.tcp.keepalive_secs, 77);
        assert!(bp.obfuscation.quic.enabled);
    }

    #[test]
    fn structured_form_rejects_unknown_keys_at_every_configuration_layer() {
        let cfg = crate::config::parse_server_config("[profile:main]\n[user:alice]\n").unwrap();
        for pointer in [
            "",
            "/web",
            "/auth",
            "/logging",
            "/profiles/0",
            "/profiles/0/bind",
            "/profiles/0/obfuscation",
            "/profiles/0/performance/udp",
            "/auth/users/0",
            "/auth/users/0/bandwidth",
        ] {
            let mut value = serde_json::to_value(&cfg).unwrap();
            value
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("misspelled_setting".into(), serde_json::json!(true));
            assert!(
                crate::config::decode_server_form(value).is_err(),
                "accepted unknown field at {pointer}"
            );
        }
        let mut value = serde_json::to_value(&cfg).unwrap();
        value["auth"]["users"][0]["metadata"] = serde_json::json!({"custom_label": "retained"});
        assert!(crate::config::decode_server_form(value).is_ok());
    }

    #[test]
    fn standalone_users_reject_duplicate_users_and_groups() {
        for kind in ["user", "group"] {
            let raw = format!("[{kind}:alice]\n[{kind}: alice ]\n");
            assert!(UsersDb::parse_strict(&raw, "test-users.conf")
                .unwrap_err()
                .to_string()
                .contains("duplicate"));
        }
    }

    #[test]
    fn duplicate_identity_sections_are_rejected_before_folding() {
        for kind in ["user", "group", "profile"] {
            let raw = format!("[profile:main]\n[{kind}:same]\n[{kind}: same ]\n");
            assert!(crate::config::parse_server_config(&raw)
                .unwrap_err()
                .to_string()
                .contains("duplicate"));
        }
        let raw = "[profile:main]\n[user:alice]\nenabled=true\n[user:alice]\nenabled=false\n";
        assert!(crate::config::parse_server_config_reporting(raw).is_err());
    }

    #[test]
    fn comma_profile_names_are_rejected_in_ini_and_api_models() {
        assert!(crate::config::parse_server_config("[profile:a,b]\n").is_err());
        let mut cfg = crate::config::parse_server_config("[profile:a]\n[user:alice]\n").unwrap();
        cfg.auth.users[0].profiles = vec!["a,b".into()];
        let db = UsersDb {
            users: cfg.auth.users,
            groups: cfg.auth.groups,
        };
        assert!(db.validate_network_fields().is_err());
    }

    #[test]
    fn direct_cipher_is_strict_and_roundtrips_through_ini_and_panel_json() {
        use super::super::peer_cipher::PeerCipher;
        let base = "[profile:test]\ntun.device_type = tun\nrouting.client_to_client = true\nrouting.peer_direct = true\n";
        for cipher in [
            PeerCipher::Auto,
            PeerCipher::Aes128Gcm,
            PeerCipher::Aes256Gcm,
            PeerCipher::ChaCha20Poly1305,
        ] {
            let raw = format!("{base}routing.peer_direct_cipher = {}\n", cipher.as_str());
            let (cfg, findings) = crate::config::parse_server_config_reporting(&raw).unwrap();
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(cfg.profiles[0].routing.peer_direct_cipher, cipher);
            let json = serde_json::to_value(&cfg).unwrap();
            assert_eq!(
                json["profiles"][0]["routing"]["peer_direct_cipher"],
                cipher.as_str()
            );
            let from_panel: super::super::server::ServerConfig =
                serde_json::from_value(json).unwrap();
            let saved = from_panel.to_ini_string();
            let (roundtrip, findings) =
                crate::config::parse_server_config_reporting(&saved).unwrap();
            assert!(findings.is_empty(), "{findings:?}");
            assert_eq!(roundtrip.profiles[0].routing.peer_direct_cipher, cipher);
        }
        let (_, findings) = crate::config::parse_server_config_reporting(&format!(
            "{base}routing.peer_direct_cipher = none\n"
        ))
        .unwrap();
        assert!(!findings.is_empty());
    }

    #[test]
    fn group_sections_have_stable_order_in_server_and_users_ini() {
        let mut first = UsersDb::default();
        first.groups.insert(
            "zeta".into(),
            GroupTemplate {
                max_sessions: Some(2),
                ..Default::default()
            },
        );
        first.groups.insert(
            "alpha".into(),
            GroupTemplate {
                max_sessions: Some(1),
                ..Default::default()
            },
        );
        let mut second = UsersDb::default();
        second.groups.insert(
            "alpha".into(),
            GroupTemplate {
                max_sessions: Some(1),
                ..Default::default()
            },
        );
        second.groups.insert(
            "zeta".into(),
            GroupTemplate {
                max_sessions: Some(2),
                ..Default::default()
            },
        );

        let first_users_ini = first.to_ini_string();
        assert_eq!(first_users_ini, second.to_ini_string());
        assert!(
            first_users_ini.find("[group:alpha]").unwrap()
                < first_users_ini.find("[group:zeta]").unwrap()
        );

        let mut first_server = ServerConfig::default();
        first_server.auth.groups = first.groups;
        let mut second_server = ServerConfig::default();
        second_server.auth.groups = second.groups;
        let first_server_ini = first_server.to_ini_string();
        assert_eq!(first_server_ini, second_server.to_ini_string());
        assert!(
            first_server_ini.find("[group:alpha]").unwrap()
                < first_server_ini.find("[group:zeta]").unwrap()
        );
    }

    #[test]
    fn dynamic_profile_and_user_keys_have_stable_order() {
        let mut first_profile = ProfileConfig::default();
        let mut second_profile = ProfileConfig::default();
        for (name, ipv4, ipv6) in [
            ("zeta", "10.0.0.2", "fd00::2"),
            ("alpha", "10.0.0.1", "fd00::1"),
        ] {
            first_profile
                .pool
                .static_reservations
                .insert(name.into(), ipv4.into());
            first_profile
                .pool
                .ipv6
                .static_reservations
                .insert(name.into(), ipv6.into());
        }
        for (name, ipv4, ipv6) in [
            ("alpha", "10.0.0.1", "fd00::1"),
            ("zeta", "10.0.0.2", "fd00::2"),
        ] {
            second_profile
                .pool
                .static_reservations
                .insert(name.into(), ipv4.into());
            second_profile
                .pool
                .ipv6
                .static_reservations
                .insert(name.into(), ipv6.into());
        }
        let first_server = ServerConfig {
            profiles: vec![first_profile],
            ..Default::default()
        };
        let second_server = ServerConfig {
            profiles: vec![second_profile],
            ..Default::default()
        };
        let ini = first_server.to_ini_string();
        assert_eq!(ini, second_server.to_ini_string());
        for prefix in ["pool.reservation.", "pool.ipv6.reservation."] {
            assert!(
                ini.find(&format!("{prefix}alpha")).unwrap()
                    < ini.find(&format!("{prefix}zeta")).unwrap()
            );
        }

        let mut first_user = UserEntry {
            username: "alice".into(),
            ..Default::default()
        };
        first_user.metadata.insert("zeta".into(), "2".into());
        first_user.metadata.insert("alpha".into(), "1".into());
        let mut second_user = UserEntry {
            username: "alice".into(),
            ..Default::default()
        };
        second_user.metadata.insert("alpha".into(), "1".into());
        second_user.metadata.insert("zeta".into(), "2".into());
        let first_users = UsersDb {
            users: vec![first_user],
            ..Default::default()
        };
        let second_users = UsersDb {
            users: vec![second_user],
            ..Default::default()
        };
        let users_ini = first_users.to_ini_string();
        assert_eq!(users_ini, second_users.to_ini_string());
        assert!(
            users_ini.find("metadata.alpha").unwrap() < users_ini.find("metadata.zeta").unwrap()
        );
    }

    #[test]
    fn inline_users_and_groups_round_trip() {
        let src = "\
[auth]
require_client_key_proof = true

[profile:tcp]
bind.port = 443

[user:alice]
password_hash = $argon2id$v=19$m=16384,t=2,p=1$abc$def
profiles = tcp, udp
max_sessions = 3
bandwidth.limit_mbps = 50
route = 10.20.0.0/16 gateway=10.0.0.1 metric=100

[group:staff]
bandwidth_limit_mbps = 100
max_sessions = 5
";
        let doc = IniDoc::parse(src).unwrap();
        let cfg = ServerConfig::from_ini(&doc).unwrap();
        assert_eq!(cfg.auth.users.len(), 1);
        let u = &cfg.auth.users[0];
        assert_eq!(u.username, "alice");
        assert_eq!(u.profiles, vec!["tcp", "udp"]);
        assert_eq!(u.max_sessions, 3);
        assert_eq!(u.bandwidth.limit_mbps, 50);
        assert_eq!(u.routes.len(), 1);
        assert_eq!(u.routes[0].cidr, "10.20.0.0/16");
        assert_eq!(u.routes[0].gateway.as_deref(), Some("10.0.0.1"));
        assert_eq!(u.routes[0].metric, Some(100));
        assert_eq!(cfg.auth.groups["staff"].bandwidth_limit_mbps, Some(100));
        assert_eq!(cfg.auth.groups["staff"].max_sessions, Some(5));

        // standalone users-db round-trip via the same section codec
        let db = UsersDb::from_ini(&doc);
        assert_eq!(db.users.len(), 1);
        let out = db.to_ini_string();
        let db2 = UsersDb::from_ini(&IniDoc::parse(&out).unwrap());
        assert_eq!(db2.users[0].username, "alice");
        assert_eq!(db2.users[0].bandwidth.limit_mbps, 50);
    }

    #[test]
    fn serializes_users_file_together_with_inline_users() {
        // File mode (the default): no inline users → `users_file` is written, no [user:*].
        let file_mode =
            "[auth]\nusers_file = /etc/qeli/custom-users.conf\n\n[profile:tcp]\nbind.port = 443\n";
        let cfg = ServerConfig::from_ini(&IniDoc::parse(file_mode).unwrap()).unwrap();
        let out = cfg.to_ini_string();
        assert!(out.contains("users_file = /etc/qeli/custom-users.conf"));
        assert!(
            !out.contains("[user:"),
            "file-mode config must not gain inline users"
        );

        // Mixed mode: inline users and the configured users file are both preserved; runtime
        // loads their union and lets the external file win duplicate names.
        let inline_mode = "[auth]\nusers_file = /etc/qeli/custom-users.conf\n\n[profile:tcp]\nbind.port = 443\n\n[user:alice]\npassword_hash = $argon2id$v=19$m=16384,t=2,p=1$abc$def\n";
        let cfg2 = ServerConfig::from_ini(&IniDoc::parse(inline_mode).unwrap()).unwrap();
        let out2 = cfg2.to_ini_string();
        assert!(out2.contains("[user:alice]"));
        assert!(
            out2.contains("users_file = /etc/qeli/custom-users.conf"),
            "mixed config must preserve the authoritative users file"
        );
    }

    #[test]
    fn udp_record_probability_round_trip_preserves_explicit_defaults() {
        let key = "obf.recordizer.record.full_probability";
        for value in [None, Some("0.72"), Some("0.9"), Some("1")] {
            let line = value.map_or_else(String::new, |v| format!("{key} = {v}\n"));
            let ini = format!("[profile:p]\nbind.port = 443\nbind.transport = udp\n{line}");
            let parsed = crate::config::parse_server_config(&ini).unwrap();
            let json = serde_json::to_value(&parsed).unwrap();
            let decoded: ServerConfig = serde_json::from_value(json).unwrap();
            let saved = decoded.to_ini_string();
            assert_eq!(saved.contains(key), value.is_some());
            let back = crate::config::parse_server_config(&saved).unwrap();
            let record = &back.profiles[0].obfuscation.recordizer.record;
            assert_eq!(record.adaptive_udp(), value.is_none());
            assert_eq!(
                record.full_probability,
                value.unwrap_or("0.72").parse::<f64>().unwrap()
            );
        }
    }

    #[test]
    fn udp_receive_buffer_mode_survives_server_ini_round_trip() {
        let automatic = crate::config::parse_server_config(
            "[profile:p]\nbind.port = 443\nbind.transport = udp\n",
        )
        .unwrap();
        assert!(automatic.profiles[0].performance.udp.recv_buffer_auto);
        assert!(
            !automatic
                .to_ini_string()
                .contains("perf.udp.recv_buffer_size"),
            "an omitted size must remain the implicit automatic policy"
        );

        let fixed = crate::config::parse_server_config(
            "[profile:p]\nbind.port = 443\nbind.transport = udp\n\
             perf.udp.recv_buffer_size = 4194304\n",
        )
        .unwrap();
        assert!(!fixed.profiles[0].performance.udp.recv_buffer_auto);
        let text = fixed.to_ini_string();
        assert!(text.contains("perf.udp.recv_buffer_size = 4194304"));
        let back = crate::config::parse_server_config(&text).unwrap();
        assert!(!back.profiles[0].performance.udp.recv_buffer_auto);
    }

    /// The structured panel performs INI -> JSON -> ServerConfig -> INI.  The automatic/fixed
    /// distinction is semantic even when the numeric value happens to equal the 4 MiB default,
    /// so it must survive that complete path rather than only a direct INI round-trip.
    #[test]
    fn udp_receive_buffer_mode_survives_structured_json_round_trip() {
        let fixed = crate::config::parse_server_config(
            "[profile:p]\nbind.port = 443\nbind.transport = udp\n\
             perf.udp.recv_buffer_size = 4194304\n",
        )
        .unwrap();
        let json = serde_json::to_value(&fixed).unwrap();
        assert_eq!(
            json["profiles"][0]["performance"]["udp"]["recv_buffer_auto"],
            serde_json::Value::Bool(false),
            "the structured API must carry the fixed/automatic policy bit"
        );
        let decoded: ServerConfig = serde_json::from_value(json).unwrap();
        let text = decoded.to_ini_string();
        assert!(text.contains("perf.udp.recv_buffer_size = 4194304"));
        let back = crate::config::parse_server_config(&text).unwrap();
        assert!(!back.profiles[0].performance.udp.recv_buffer_auto);
    }

    /// Every statically read key and dynamic key family is present in this fixture;
    /// scripts/gen_roundtrip_fixture.py --check verifies coverage and fixture parity.
    /// Compare the complete parsed structures to catch fields lost on serialization.
    /// Runtime ranges and non-default value coverage require separate tests.
    #[test]
    fn exhaustive_round_trip_every_server_key() {
        let ini_src = r####"
[auth]
users_file = /tmp/qeli-roundtrip-users.conf
require_client_key_proof = true
bind_static_to_session = false
brute_force.enabled = false
brute_force.max_attempts = 9
brute_force.window_secs = 120
brute_force.lockout_secs = 600

[logging]
level = debug
file = /tmp/qeli-rt.log
format = json
time_format = rfc3339

[web]
enabled = true
bind = 0.0.0.0
port = 9091
username = root2
password_hash = $argon2id$v=19$m=16384,t=2,p=1$c2FsdHNhbHQ$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
insecure_no_auth = true
secure_cookie = true
persist_session_key = false
tls = true
tls_cert = /tmp/c.pem
tls_key = /tmp/k.pem
allowed_ips = 10.0.0.0/8
public_host = vpn.example.com
allowed_origins = https://a.example
trusted_proxies = 10.1.1.1
base_path = /panel
csrf = false
update_check = true
session_ttl_secs = 3600
brute_force.enabled = true
brute_force.max_attempts = 4
brute_force.window_secs = 90
brute_force.lockout_secs = 300

[user:carol]
password_hash = $argon2id$v=19$m=16384,t=2,p=1$c2FsdHNhbHQ$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
password_enc = ENCVAL123
metadata.note = roundtrip annotation
static_ip = 10.5.0.77
static_ipv6 = fd42:5::77
enabled = false
allowed_networks = 10.0.0.0/8,172.16.0.0/12
group = staff
max_sessions = 3
data_limit_gb = 50
expire_at = 4102444800
profiles = tcpx,udpx
bandwidth.limit_mbps = 100
bandwidth.burst_mbps = 150
client_subnet = 192.168.88.0/24
route = 10.77.0.0/16 gateway=10.5.0.1 metric=7

[group:staff]
bandwidth_limit_mbps = 200
max_sessions = 10
allowed_networks = 10.0.0.0/8

[profile:tcpx]
enabled = false
roaming.enabled = true
roaming.grace_secs = 51
roaming.max_orphaned = 77
roaming.max_orphan_bytes = 8388608
identity_key = /tmp/id-t.key
bind.address = 192.168.5.5
bind.port = 8501
bind.transport = tcp
listen = 192.168.5.6:8501 tcp
tun.name = tunat
tun.address = 10.5.0.1
tun.ip_mode = dual
tun.ipv6_address = fd42:5::1
tun.mtu = 1380
tun.tx_queue_len = 2000
tun.device_type = tap
tun.queues = 2
pool.cidr = 10.5.0.0/16
pool.ipv6.cidr = fd42:5::/64
pool.ipv6.exclude = fd42:5::2
pool.exclude = 10.5.0.2
pool.reservation.alice = 10.5.0.50
pool.ipv6.reservation.alice = fd42:5::50
routing.client_to_client = true
routing.forward_private = false
routing.nat.enabled = true
routing.nat.interface = eth7
routing.ipv6.mode = route
routing.ipv6.interface = eth7
routing.ipv6.ndp_proxy = required
routing.ipv6.ndp_proxy_interface = eth7
routing.post_up = echo up
routing.post_down = echo down
route = 10.5.9.0/24 gateway=10.5.0.1 metric=42 desc=lan seg
dns.enabled = false
dns.listen = 10.5.0.1
dns.listen_ipv6 = fd42:5::1
dns.port = 5353
dns.upstream = 9.9.9.9
dns.upstream_protocol = tcp
dns.cache_size = 256
dns.timeout_secs = 7
dns.blocklist = ads.example
dns.push_servers = 1.0.0.1
dhcp.enabled = true
dhcp.listen = 10.5.0.1
dhcp.pool_start = 10.5.0.100
dhcp.pool_end = 10.5.0.200
dhcp.lease_time_secs = 7200
dhcp.domain_name = lan.local
obf.mode = obfs
obf.obfs_key = shared-secret-t
obf.obfs_fronting = none
obf.tls.server_name = www.bing.com
obf.tls.reality_proxy.enabled = true
obf.tls.reality_proxy.target = www.apple.com
obf.tls.reality_proxy.target_port = 8443
obf.tls.reality_proxy.short_ids = deadbeef
obf.tls.reality_proxy.real_tls = true
obf.tls.reality_proxy.handrolled = false
obf.tls.reality_proxy.peek_timeout_ms = 900
obf.padding.enabled = false
obf.padding.min_bytes = 48
obf.padding.max_bytes = 900
obf.padding.randomize = false
obf.padding.probability = 0.5
obf.fragmentation.enabled = false
obf.fragmentation.min_chunk_size = 100
obf.fragmentation.max_chunk_size = 900
obf.fragmentation.max_fragments_per_packet = 8
obf.heartbeat.enabled = false
obf.heartbeat.interval_ms = 9000
obf.heartbeat.data_size_bytes = 24
obf.heartbeat.jitter_ms = 300
obf.traffic_normalization.enabled = true
obf.traffic_normalization.round_sizes = 100,200
obf.traffic_shaping.enabled = true
obf.traffic_shaping.idle_gap_mean_ms = 500
obf.traffic_shaping.idle_gap_min_ms = 30
obf.traffic_shaping.idle_gap_max_ms = 5000
obf.traffic_shaping.budget_bytes_per_sec = 8192
obf.traffic_shaping.min_size = 50
obf.traffic_shaping.max_size = 900
obf.traffic_shaping.stealth = true
obf.traffic_shaping.stealth_rate_mbps = 5
obf.recordizer.policy = prefer
obf.recordizer.batch.mode = opportunistic
obf.recordizer.batch.delay_min_ms = 3
obf.recordizer.batch.delay_max_ms = 11
obf.recordizer.batch.max_packets = 7
obf.recordizer.batch.max_queue_bytes = 123456
obf.recordizer.record.max_payload_bytes = 1200
obf.recordizer.record.small_min_ratio = 0.2
obf.recordizer.record.small_max_ratio = 0.7
obf.recordizer.record.full_probability = 0.33
obf.recordizer.fragment.enabled = false
obf.recordizer.fragment.reassembly_timeout_ms = 4321
obf.recordizer.fragment.max_inflight_packets = 23
obf.recordizer.fragment.max_reassembly_bytes = 765432
obf.recordizer.fragment.max_fragments_per_packet = 17
obf.anti_fingerprinting.enabled = true
obf.anti_fingerprinting.add_jitter_to_handshake = false
obf.awg.enabled = true
obf.awg.jc = 5
obf.awg.jmin = 30
obf.awg.jmax = 150
obf.multipath.enabled = true
obf.multipath.max_streams = 6
obf.multipath.adaptive = true
perf.tcp.nodelay = false
perf.tcp.keepalive_secs = 45
perf.tcp.send_buffer_size = 131072
perf.tcp.recv_buffer_size = 131072
perf.udp.send_buffer_size = 131072
perf.udp.recv_buffer_size = 2097152
perf.tun.read_buffer_size = 32768
perf.connection.max_clients = 64
perf.connection.handshake_timeout_secs = 8
perf.connection.idle_timeout_secs = 300
perf.connection.new_session_rate_max = 20
perf.connection.new_session_rate_window_secs = 11

[profile:udpx]
enabled = false
roaming.enabled = true
roaming.grace_secs = 51
roaming.max_orphaned = 77
roaming.max_orphan_bytes = 8388608
identity_key = /tmp/id-u.key
bind.address = 192.168.5.5
bind.port = 8502
bind.transport = udp
listen = 192.168.5.6:8502 udp
tun.name = tunau
tun.address = 10.6.0.1
tun.ip_mode = dual
tun.ipv6_address = fd42:6::1
tun.mtu = 1380
tun.tx_queue_len = 2000
tun.device_type = tap
tun.queues = 2
pool.cidr = 10.6.0.0/16
pool.ipv6.cidr = fd42:6::/64
pool.ipv6.exclude = fd42:6::2
pool.exclude = 10.6.0.2
pool.reservation.alice = 10.6.0.50
pool.ipv6.reservation.alice = fd42:6::50
routing.client_to_client = true
routing.forward_private = false
routing.nat.enabled = true
routing.nat.interface = eth7
routing.ipv6.mode = route
routing.ipv6.interface = eth7
routing.ipv6.ndp_proxy = required
routing.ipv6.ndp_proxy_interface = eth7
routing.post_up = echo up
routing.post_down = echo down
route = 10.6.9.0/24 gateway=10.6.0.1 metric=42 desc=lan seg
dns.enabled = false
dns.listen = 10.6.0.1
dns.listen_ipv6 = fd42:6::1
dns.port = 5353
dns.upstream = 9.9.9.9
dns.upstream_protocol = tcp
dns.cache_size = 256
dns.timeout_secs = 7
dns.blocklist = ads.example
dns.push_servers = 1.0.0.1
dhcp.enabled = true
dhcp.listen = 10.6.0.1
dhcp.pool_start = 10.6.0.100
dhcp.pool_end = 10.6.0.200
dhcp.lease_time_secs = 7200
dhcp.domain_name = lan.local
obf.mode = obfs
obf.obfs_key = shared-secret-u
obf.obfs_fronting = none
obf.tls.server_name = www.bing.com
obf.tls.reality_proxy.enabled = true
obf.tls.reality_proxy.target = www.apple.com
obf.tls.reality_proxy.target_port = 8443
obf.tls.reality_proxy.short_ids = deadbeef
obf.tls.reality_proxy.real_tls = true
obf.tls.reality_proxy.handrolled = false
obf.tls.reality_proxy.peek_timeout_ms = 900
obf.padding.enabled = false
obf.padding.min_bytes = 48
obf.padding.max_bytes = 900
obf.padding.randomize = false
obf.padding.probability = 0.5
obf.fragmentation.enabled = false
obf.fragmentation.min_chunk_size = 100
obf.fragmentation.max_chunk_size = 900
obf.fragmentation.max_fragments_per_packet = 8
obf.heartbeat.enabled = false
obf.heartbeat.interval_ms = 9000
obf.heartbeat.data_size_bytes = 24
obf.heartbeat.jitter_ms = 300
obf.traffic_normalization.enabled = true
obf.traffic_normalization.round_sizes = 100,200
obf.traffic_shaping.enabled = true
obf.traffic_shaping.idle_gap_mean_ms = 500
obf.traffic_shaping.idle_gap_min_ms = 30
obf.traffic_shaping.idle_gap_max_ms = 5000
obf.traffic_shaping.budget_bytes_per_sec = 8192
obf.traffic_shaping.min_size = 50
obf.traffic_shaping.max_size = 900
obf.traffic_shaping.stealth = true
obf.traffic_shaping.stealth_rate_mbps = 5
obf.recordizer.policy = required
obf.recordizer.batch.mode = opportunistic
obf.recordizer.batch.delay_min_ms = 3
obf.recordizer.batch.delay_max_ms = 11
obf.recordizer.batch.max_packets = 7
obf.recordizer.batch.max_queue_bytes = 123456
obf.recordizer.record.max_payload_bytes = 1200
obf.recordizer.record.small_min_ratio = 0.2
obf.recordizer.record.small_max_ratio = 0.7
obf.recordizer.record.full_probability = 0.33
obf.recordizer.fragment.enabled = false
obf.recordizer.fragment.reassembly_timeout_ms = 4321
obf.recordizer.fragment.max_inflight_packets = 23
obf.recordizer.fragment.max_reassembly_bytes = 765432
obf.recordizer.fragment.max_fragments_per_packet = 17
obf.anti_fingerprinting.enabled = true
obf.anti_fingerprinting.add_jitter_to_handshake = false
obf.awg.enabled = true
obf.awg.jc = 5
obf.awg.jmin = 30
obf.awg.jmax = 150
obf.quic.enabled = true
perf.tun.read_buffer_size = 32768
perf.connection.max_clients = 64
perf.connection.handshake_timeout_secs = 8
perf.connection.idle_timeout_secs = 300
perf.connection.new_session_rate_max = 20
perf.connection.new_session_rate_window_secs = 11

"####;
        let orig = crate::config::parse_server_config(ini_src).unwrap();
        let ini = orig.to_ini_string();
        let doc = IniDoc::parse(&ini).unwrap();
        let back = ServerConfig::from_ini(&doc).unwrap();
        assert!(doc.bad_values().is_empty(), "{:?}", doc.bad_values());
        assert!(doc.unread_keys().is_empty(), "{:?}", doc.unread_keys());
        let a = serde_json::to_value(&orig).unwrap();
        let b = serde_json::to_value(&back).unwrap();
        assert_eq!(a, b, "server INI round-trip dropped or altered a field");

        // Spot-checks on the long tail so a failure names the offender.
        let tcp = back.profiles.iter().find(|p| p.name == "tcpx").unwrap();
        let udp = back.profiles.iter().find(|p| p.name == "udpx").unwrap();
        assert_eq!(tcp.tun.device_type, "tap");
        assert_eq!(tcp.tun.queues, 2);
        assert_eq!(tcp.obfuscation.multipath.max_streams, 6);
        assert!(tcp.obfuscation.traffic_shaping.stealth);
        assert_eq!(tcp.obfuscation.traffic_shaping.stealth_rate_mbps, 5);
        assert!(tcp.obfuscation.anti_fingerprinting.enabled);
        assert!(!tcp.performance.tcp.nodelay);
        assert_eq!(tcp.dns.upstream_protocol, "tcp");
        assert!(udp.obfuscation.quic.enabled);
        assert!(back.web.enabled);
        assert_eq!(back.web.session_ttl_secs, 3600);
        assert!(back.web.tls);
        assert_eq!(back.web.brute_force.max_attempts, 4);
        assert_eq!(back.auth.brute_force.max_attempts, 9);
        assert_eq!(back.logging.time_format, "rfc3339");
    }
}
