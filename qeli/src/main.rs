// Modules live in the library crate (`src/lib.rs`) so the realtls FFI can be
// cross-compiled as a cdylib for Android/Windows. The binary only drives the CLI
// (server/client), which is Linux-only — build the cdylib with `--lib`.
use qeli::config;
#[cfg(target_os = "linux")]
use qeli::{client, server};
use qeli_core as qeli;

#[cfg(not(target_os = "linux"))]
compile_error!("the qeli *binary* is Linux-only (the realtls FFI library is cross-platform)");

// A glibc-allocator server is valid for debug/test work, but must never become a
// deployable release binary: under handshake churn its retained arenas caused the
// production RSS regression that jemalloc was introduced to prevent. Keep the guard
// in this binary target so FFI cdylibs and the standalone router client stay isolated.
#[cfg(all(target_os = "linux", not(debug_assertions), not(feature = "jemalloc")))]
compile_error!("release qeli server builds require --features jemalloc");

use clap::{Parser, Subcommand};
use std::path::PathBuf;

mod embedded_licenses;

// Server builds (`--features jemalloc`) swap in jemalloc as the global allocator.
// glibc malloc retains freed arenas → the data-plane worker's RSS plateaus around
// ~180 MB under handshake churn (up to 8 arenas × ~20 MB, never returned to the OS).
// jemalloc fragments far less and decays freed pages back to the kernel, keeping RSS
// bounded (~40-60 MB). Only defined for the Linux binary (main.rs is Linux-only) and
// only when the opt-in feature is on, so the FFI cdylib and router client are
// untouched. Universal: the allocator ships inside the binary → identical bounded
// behaviour on any server regardless of the host libc/distro.
#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Read by scripts/linux_release.py even after stripping, without executing the binary.
// Retained from main below; text in a dependency notice is not allocator evidence.
#[cfg(all(feature = "jemalloc", not(debug_assertions)))]
#[used]
#[link_section = ".qeli.alloc"]
static RELEASE_ALLOCATOR: [u8; b"qeli-allocator-v1:jemalloc\0".len()] =
    *b"qeli-allocator-v1:jemalloc\0";

#[derive(Parser)]
#[command(name = "qeli", about = "Obfuscated VPN with custom protocol", version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Manage administrator tokens for the Qeli HTTP API.
    ApiToken {
        #[command(subcommand)]
        action: ApiTokenCommand,
    },
    /// View or export the original license texts embedded in this executable.
    Licenses {
        #[arg(long, conflicts_with_all = ["export", "list"])]
        file: Option<String>,
        #[arg(long, conflicts_with = "list")]
        export: Option<PathBuf>,
        #[arg(long)]
        list: bool,
    },
    /// Run in server mode
    Server {
        #[arg(short, long, default_value = "/etc/qeli/server.conf")]
        config: PathBuf,
    },
    /// Internal: the data-plane worker child spawned by `server`. Not for direct
    /// use — `server` is the supervisor that manages it.
    #[command(name = "_worker", hide = true)]
    Worker {
        #[arg(short, long, default_value = "/etc/qeli/server.conf")]
        config: PathBuf,
        #[arg(long, hide = true)]
        startup_snapshot: bool,
    },
    /// Validate a config file and exit — no listeners, no TUN, no service.
    ///
    /// Reports three things the normal startup path cannot tell you apart:
    /// syntax errors, schema errors (the same checks the data-plane worker runs),
    /// and keys nothing ever reads — i.e. typos, which are otherwise silent.
    #[command(name = "check-config")]
    CheckConfig {
        #[arg(short, long, default_value = "/etc/qeli/server.conf")]
        config: PathBuf,
        /// Validate as a client config (`[qeli]`) instead of a server config.
        #[arg(long)]
        client: bool,
    },
    /// Run in client mode
    Client {
        #[arg(short, long, default_value = "/etc/qeli/client.conf")]
        config: PathBuf,
        #[arg(long, hide = true)]
        startup_snapshot: bool,
    },
    /// List currently connected clients
    #[command(name = "list-clients")]
    ListClients {
        #[arg(long, default_value_t = qeli::server::control::control_socket_path())]
        socket: String,
    },
    /// Verify that the supervised VPN worker has started all enabled profiles.
    ServerReady {
        #[arg(long)]
        supervisor_pid: i32,
        /// Override the control socket configured in the supervisor's environment.
        #[arg(long)]
        socket: Option<String>,
    },
    /// Forcefully disconnect a user
    Kick {
        username: String,
        #[arg(long, default_value_t = qeli::server::control::control_socket_path())]
        socket: String,
    },
    /// Set bandwidth limit for a user (0 = unlimited)
    #[command(name = "set-bandwidth")]
    SetBandwidth {
        username: String,
        /// Bandwidth limit in Mbit/s (0 = unlimited)
        mbps: u32,
        #[arg(long, default_value_t = qeli::server::control::control_socket_path())]
        socket: String,
    },
    /// Show routes configured for a user
    #[command(name = "show-routes")]
    ShowRoutes {
        username: String,
        #[arg(long, default_value_t = qeli::server::control::control_socket_path())]
        socket: String,
    },
    /// Disable user permanently (kick + block reconnects)
    #[command(name = "disable-user")]
    DisableUser {
        username: String,
        #[arg(long, default_value_t = qeli::server::control::control_socket_path())]
        socket: String,
    },
    /// Re-enable a previously disabled user
    #[command(name = "enable-user")]
    EnableUser {
        username: String,
        #[arg(long, default_value_t = qeli::server::control::control_socket_path())]
        socket: String,
    },
    /// List IPs currently blocked by brute-force protection (wrong-password lockout)
    #[command(name = "list-blocked")]
    ListBlocked {
        #[arg(long, default_value_t = qeli::server::control::control_socket_path())]
        socket: String,
    },
    /// Unblock an IP locked by brute-force protection (or --all to clear every IP)
    #[command(name = "unblock")]
    Unblock {
        /// IP address to unblock (omit when using --all)
        ip: Option<String>,
        /// Unblock every currently-blocked IP
        #[arg(long)]
        all: bool,
        #[arg(long, default_value_t = qeli::server::control::control_socket_path())]
        socket: String,
    },
    /// Show each profile's server identity public key (pin these on clients).
    /// Loads existing keys, or creates them if absent (same as server startup).
    #[command(name = "show-identity")]
    ShowIdentity {
        #[arg(short, long, default_value = "/etc/qeli/server.conf")]
        config: PathBuf,
    },
    /// Rotate (regenerate) one profile's server identity key. Clients of that
    /// profile must update auth.server_public_key afterwards.
    #[command(name = "rotate-identity")]
    RotateIdentity {
        /// Profile name whose identity key to regenerate
        profile: String,
        #[arg(short, long, default_value = "/etc/qeli/server.conf")]
        config: PathBuf,
    },
    /// Add a new client (user) to the users file. Hashes the password with
    /// Argon2 and appends the record; optionally prints a `qeli://` share link
    /// (a QR for it) so the client can be imported on a phone in one shot.
    #[command(name = "add-client")]
    AddClient {
        /// Username for the new client
        username: String,
        /// Password (plaintext). VISIBLE TO EVERY LOCAL USER in /proc/<pid>/cmdline and in
        /// the shell history — prefer --password-stdin, or omit it entirely and let a
        /// strong random one be generated and printed once. The users database stores its
        /// Argon2 hash and may also store a reversibly encrypted `password_enc` for panel
        /// link/QR re-issue; protect `/var/lib/qeli/panel-secret.key` accordingly.
        #[arg(short, long)]
        password: Option<String>,
        /// Read the password from stdin (first line), so it never appears in the process
        /// list. `echo -n 's3cret' | qeli add-client alice --password-stdin`.
        ///
        /// Process arguments on Linux are world-readable through /proc, and both this and
        /// `set-web-password` accepted the secret only that way — so any unprivileged local
        /// account polling /proc during a `sudo qeli add-client … --password …` captured a
        /// VPN credential, or the panel admin password. They also land in auditd's execve
        /// records and in whatever collects them. (Audit 2026-08-04.)
        #[arg(long, conflicts_with = "password")]
        password_stdin: bool,
        /// Restrict this client to these profiles (comma-separated). Empty = all profiles.
        #[arg(long)]
        profiles: Option<String>,
        /// Static tunnel IP for this client (optional).
        #[arg(long)]
        static_ip: Option<String>,
        /// Static IPv6 tunnel address for this client (optional).
        #[arg(long)]
        static_ipv6: Option<String>,
        /// Max concurrent sessions (0 = group/default).
        #[arg(long, default_value_t = 0)]
        max_sessions: u32,
        /// Also print a qeli:// share link for the given profile. Requires --host.
        #[arg(long)]
        link: bool,
        /// Profile to build the share link for (defaults to the first profile).
        #[arg(long)]
        link_profile: Option<String>,
        /// Server's public reachable address for the share link (host or host:port).
        #[arg(long)]
        host: Option<String>,
        #[arg(short, long, default_value = "/etc/qeli/server.conf")]
        config: PathBuf,
    },
    /// Print a `qeli://` share link for an EXISTING user — the CLI equivalent of the
    /// panel's share/QR button, and the answer to "how do I re-send a client its config".
    ///
    /// The password is NOT retyped: it comes from the reversibly-encrypted copy stored
    /// beside the Argon2 hash when the user was created (the hash itself is one-way and
    /// can never be turned back into a link). A user created before that copy existed —
    /// or after the panel key changed — has nothing to recover, so the link can only be
    /// issued by RESETTING the password (`--reset`), which invalidates the config that
    /// user is currently using.
    ShareLink {
        /// Existing username to issue the link for.
        username: String,
        /// Server's public reachable address for the link (host or host:port). Falls back
        /// to `web.public_host` from the config.
        #[arg(long)]
        host: Option<String>,
        /// Profile to build the link for (defaults to the first profile).
        #[arg(long)]
        profile: Option<String>,
        /// Label shown in the client UI (defaults to `<profile>-<port>`).
        #[arg(long)]
        label: Option<String>,
        /// Generate and store a NEW password when none can be recovered. The user's
        /// current config STOPS WORKING; the new password is printed once.
        #[arg(long)]
        reset: bool,
        #[arg(short, long, default_value = "/etc/qeli/server.conf")]
        config: PathBuf,
    },
    /// Set (or generate) the web admin-panel login in the server config — for a
    /// fresh install where you have no panel access yet. Writes web.username /
    /// web.password_hash (Argon2id, random salt) into the `[web]` section,
    /// preserving comments, and enables the panel. Restart qeli to apply.
    #[command(name = "set-web-password")]
    SetWebPassword {
        /// Admin username for the panel login.
        #[arg(long, default_value = "admin")]
        username: String,
        /// Password (plaintext). VISIBLE TO EVERY LOCAL USER in /proc/<pid>/cmdline —
        /// prefer --password-stdin, or omit it and let a strong random one be generated
        /// and printed once (only the Argon2id hash is stored in the config).
        #[arg(short, long)]
        password: Option<String>,
        /// Read the password from stdin (first line) so it never reaches the process list.
        /// See the note on `add-client --password-stdin`. (Audit 2026-08-04.)
        #[arg(long, conflicts_with = "password")]
        password_stdin: bool,
        /// Only set credentials; do NOT flip web.enabled = true.
        #[arg(long)]
        no_enable: bool,
        #[arg(short, long, default_value = "/etc/qeli/server.conf")]
        config: PathBuf,
    },
    /// Install the polkit rule that lets the non-root service user restart its own
    /// systemd unit from the web panel's "Apply & Restart" (action
    /// `org.freedesktop.systemd1.manage-units`, scoped to that one user + unit).
    /// The .deb ships this rule; run this ONLY for a non-.deb install where the
    /// panel reports it is missing. Must run as root: `sudo qeli install-polkit`.
    #[command(name = "install-polkit")]
    InstallPolkit {
        /// systemd unit the panel is allowed to restart.
        #[arg(long, default_value = "qeli.service")]
        unit: String,
        /// Service user the rule authorises (the user qeli runs as).
        #[arg(long, default_value = "qeli")]
        user: String,
        /// Print the rule and target path, but do not write anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Choose the OS user the qeli systemd service runs as: `qeli` (default,
    /// unprivileged, least-privilege) or `root`. Writes a systemd drop-in override
    /// under /etc/systemd/system/<unit>.d/ — it never edits the packaged unit, so the
    /// choice survives package upgrades. Run as root; restart the service to apply.
    #[command(name = "set-service-user")]
    SetServiceUser {
        /// `qeli` (default, hardened) or `root` (no privilege separation).
        #[arg(value_parser = ["qeli", "root"])]
        user: String,
        /// systemd unit to override.
        #[arg(long, default_value = "qeli.service")]
        unit: String,
        /// Show what would change; touch nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Print the version; with `--check`, ask GitHub Releases whether a newer one
    /// exists. The check is opt-in and user-initiated: it makes ONE unauthenticated
    /// request to public release metadata (no telemetry, no identifying data) and
    /// only reports — it never downloads or installs anything.
    Version {
        /// Check GitHub for a newer release (makes one outbound HTTPS request).
        #[arg(long)]
        check: bool,
    },
}

#[derive(Subcommand)]
enum ApiTokenCommand {
    /// Issue a token and print its secret once.
    Create {
        #[arg(default_value = "admin")]
        name: String,
    },
    /// Replace a named token immediately and print its new secret once.
    Rotate {
        #[arg(default_value = "admin")]
        name: String,
    },
    /// Revoke a named token immediately.
    Revoke {
        #[arg(default_value = "admin")]
        name: String,
    },
    /// List token names and issuance times as JSON.
    #[command(alias = "status")]
    List,
}

fn manage_api_token(action: ApiTokenCommand) -> anyhow::Result<()> {
    use qeli::api_tokens::{self, Change};

    let path = api_tokens::store_path();
    let (name, change) = match action {
        ApiTokenCommand::Create { name } => (name, Change::Issue),
        ApiTokenCommand::Rotate { name } => (name, Change::Rotate),
        ApiTokenCommand::Revoke { name } => (name, Change::Revoke),
        ApiTokenCommand::List => {
            println!(
                "{}",
                serde_json::to_string_pretty(&api_tokens::list(&path)?)?
            );
            return Ok(());
        }
    };
    if let Some(token) = api_tokens::change(&path, &name, change)? {
        println!("{token}");
    }
    Ok(())
}

/// Read just the `logging` section from a config file so the logger can be set
/// up before the rest of the config is parsed. Falls back to (info, stderr) on
/// any error — the real parse later will surface config problems.
fn peek_logging(path: &PathBuf) -> (String, Option<String>, String, String) {
    if let Ok(source) = server::read_config_source(path) {
        return peek_config_logging(source.text(), || {
            source.require_trusted_file_output("logging.file")
        });
    }
    peek_config_logging("", || Ok(()))
}

fn peek_config_logging(
    text: &str,
    trust_file: impl FnOnce() -> anyhow::Result<()>,
) -> (String, Option<String>, String, String) {
    if let Ok(doc) = config::format::IniDoc::parse(text) {
        if let Some(log) = doc.section("logging") {
            let level = log.get_or("level", "info").to_string();
            let file = log
                .get("file")
                .filter(|file| !file.is_empty())
                .and_then(|path| match trust_file() {
                    Ok(()) => Some(path.to_owned()),
                    Err(error) => {
                        eprintln!("qeli: ignoring logging.file — {error}");
                        None
                    }
                });
            return (
                level,
                file,
                log.get_or("time_format", "datetime").to_string(),
                log.get_or("format", "plain").to_string(),
            );
        }
    }
    (
        "info".to_string(),
        None,
        "datetime".to_string(),
        "plain".to_string(),
    )
}

fn main() -> anyhow::Result<()> {
    #[cfg(all(feature = "jemalloc", not(debug_assertions)))]
    std::hint::black_box(&RELEASE_ALLOCATOR);
    let cli = Cli::parse();
    let startup = match &cli.command {
        Commands::Worker {
            startup_snapshot: true,
            ..
        } => Some(qeli::StartupConfig::from_stdin(false)?),
        Commands::Client {
            startup_snapshot: true,
            ..
        } => Some(qeli::StartupConfig::from_stdin(true)?),
        _ => None,
    };
    let mut builder = if matches!(&cli.command, Commands::Client { .. }) {
        tokio::runtime::Builder::new_current_thread()
    } else {
        tokio::runtime::Builder::new_multi_thread()
    };
    builder
        .enable_all()
        .build()?
        .block_on(run_cli(cli, startup))
}

async fn run_cli(cli: Cli, startup: Option<qeli::StartupConfig>) -> anyhow::Result<()> {
    // Legal inspection must not read configs, initialize tracing or change network state.
    if let Commands::Licenses { file, export, list } = &cli.command {
        embedded_licenses::run(file.as_deref(), export.as_deref(), *list)?;
        return Ok(());
    }

    // Configure logging from the config's `logging` section (level + optional
    // file) so server/client logs land where the operator expects.
    let (level, log_file, time_format, log_format) = match &cli.command {
        Commands::Server { config } | Commands::Worker { config, .. } => match &startup {
            Some(startup) => peek_config_logging(startup.text(), || {
                startup
                    .command_trust()
                    .map_err(|reason| anyhow::anyhow!("{reason}"))
            }),
            None => peek_logging(config),
        },
        Commands::Client { config, .. } => {
            let (level, file, time) = match &startup {
                Some(startup) => client::peek_startup_logging(startup),
                None => client::peek_logging(config),
            };
            (level, file, time, "plain".to_string())
        }
        _ => (
            "info".to_string(),
            None,
            "datetime".to_string(),
            "plain".to_string(),
        ),
    };
    qeli::logging::init(&level, log_file.as_deref(), &time_format, &log_format);
    // After logging, so arming announces itself. No-op unless QELI_TRACE is set.
    #[cfg(all(target_os = "linux", any(feature = "client", feature = "server")))]
    qeli::trace::init();

    match cli.command {
        Commands::ApiToken { action } => manage_api_token(action)?,
        Commands::Licenses { .. } => unreachable!("handled before startup side effects"),
        Commands::Server { config } => {
            log::info!(
                "Starting server (supervisor) with config: {}",
                config.display()
            );
            #[cfg(target_os = "linux")]
            {
                let config_str = config.to_str().ok_or_else(|| {
                    anyhow::anyhow!("config path is not valid UTF-8: {}", config.display())
                })?;
                server::run_supervisor(config_str).await?;
            }
        }

        Commands::Worker { config, .. } => {
            log::info!(
                "Starting data-plane worker with config: {}",
                config.display()
            );
            #[cfg(target_os = "linux")]
            {
                let config_str = config.to_str().ok_or_else(|| {
                    anyhow::anyhow!("config path is not valid UTF-8: {}", config.display())
                })?;
                server::run_worker_process_with_startup(config_str, startup).await?;
            }
        }

        Commands::Client { config, .. } => {
            log::info!("Qeli client version={}", env!("CARGO_PKG_VERSION"));
            log::info!("Starting client with config: {}", config.display());
            #[cfg(target_os = "linux")]
            {
                let config_str = config.to_str().ok_or_else(|| {
                    anyhow::anyhow!("config path is not valid UTF-8: {}", config.display())
                })?;
                match startup {
                    Some(startup) => client::run_client_from_startup(config_str, startup).await?,
                    None => client::run_client(config_str).await?,
                }
            }
        }

        Commands::ListClients { socket } => {
            #[cfg(target_os = "linux")]
            {
                let resp =
                    server::control::send_command(&socket, r#"{"cmd":"list-clients"}"#).await?;
                print_list_clients(&resp)?;
            }
        }

        Commands::ServerReady {
            supervisor_pid,
            socket,
        } => {
            #[cfg(target_os = "linux")]
            println!(
                "{}",
                server::control::ready_worker_pid(supervisor_pid, socket.as_deref()).await?
            );
            #[cfg(not(target_os = "linux"))]
            anyhow::bail!("Server readiness is available on Linux");
        }

        Commands::Kick { username, socket } => {
            #[cfg(target_os = "linux")]
            {
                // serde_json::json! безопасно экранирует username
                let cmd = serde_json::json!({"cmd": "kick", "username": username}).to_string();
                let resp = server::control::send_command(&socket, &cmd).await?;
                print_response(&resp);
            }
        }

        Commands::SetBandwidth {
            username,
            mbps,
            socket,
        } => {
            #[cfg(target_os = "linux")]
            {
                let cmd =
                    serde_json::json!({"cmd": "set-bandwidth", "username": username, "mbps": mbps})
                        .to_string();
                let resp = server::control::send_command(&socket, &cmd).await?;
                print_response(&resp);
            }
        }

        Commands::ShowRoutes { username, socket } => {
            #[cfg(target_os = "linux")]
            {
                let cmd =
                    serde_json::json!({"cmd": "show-routes", "username": username}).to_string();
                let resp = server::control::send_command(&socket, &cmd).await?;
                print_response(&resp);
            }
        }

        Commands::DisableUser { username, socket } => {
            #[cfg(target_os = "linux")]
            {
                let cmd =
                    serde_json::json!({"cmd": "disable-user", "username": username}).to_string();
                let resp = server::control::send_command(&socket, &cmd).await?;
                print_response(&resp);
            }
        }

        Commands::EnableUser { username, socket } => {
            #[cfg(target_os = "linux")]
            {
                let cmd =
                    serde_json::json!({"cmd": "enable-user", "username": username}).to_string();
                let resp = server::control::send_command(&socket, &cmd).await?;
                print_response(&resp);
            }
        }

        Commands::ListBlocked { socket } => {
            #[cfg(target_os = "linux")]
            {
                let resp =
                    server::control::send_command(&socket, r#"{"cmd":"list-blocked"}"#).await?;
                print_blocked_list(&resp);
            }
        }

        Commands::Unblock { ip, all, socket } => {
            #[cfg(target_os = "linux")]
            {
                let cmd = if all {
                    serde_json::json!({"cmd": "unblock-all"}).to_string()
                } else {
                    let ip = ip.ok_or_else(|| {
                        anyhow::anyhow!("provide an IP address, or --all to unblock everything")
                    })?;
                    serde_json::json!({"cmd": "unblock", "ip": ip}).to_string()
                };
                let resp = server::control::send_command(&socket, &cmd).await?;
                print_response(&resp);
            }
        }

        Commands::CheckConfig { config, client } => {
            let path = config.display().to_string();
            let server_source = if client {
                None
            } else {
                Some(
                    server::read_config_source(&config)
                        .map_err(|e| anyhow::anyhow!("cannot read {}: {}", path, e))?,
                )
            };
            let text = match &server_source {
                Some(source) => zeroize::Zeroizing::new(source.text().to_owned()),
                None => qeli::client::read_config_text(&config)
                    .map_err(|e| anyhow::anyhow!("cannot read {}: {}", path, e))?,
            };

            if client {
                config::parse_client_config_strict(&text)
                    .map_err(|e| anyhow::anyhow!("{}: {}", path, e))?;
                println!("{}: OK", path);
                return Ok(());
            }

            // Parse the document ourselves rather than going through
            // parse_*_config(), because the unread-key report needs the same
            // IniDoc the config was built from.
            let doc = config::format::IniDoc::parse(&text)
                .map_err(|e| anyhow::anyhow!("{}: {}", path, e))?;

            let mut problems = 0usize;
            {
                let cfg = config::server::ServerConfig::from_ini(&doc)
                    .map_err(|e| anyhow::anyhow!("{}: {}", path, e))?;
                // The same schema checks the data-plane worker runs at startup,
                // so `check-config` and a real start agree.
                #[cfg(target_os = "linux")]
                server::validate_profiles(&cfg)?;
                for profile in cfg.profiles.iter().filter(|p| p.enabled && p.dns.enabled) {
                    let upstreams = profile
                        .dns
                        .upstream
                        .iter()
                        .filter_map(|entry| config::server::dns_upstream_ip(entry))
                        .map(|ip| ip.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    println!("Profile '{}': DNS upstreams: {upstreams}", profile.name);
                }
                if let Some(source) = &server_source {
                    source.validate_firewall_mode_trust(&cfg)?;
                    source.validate_users_file_trust(&cfg)?;
                    source.validate_tls_paths_trust(&cfg)?;
                    for profile in &cfg.profiles {
                        source.validate_identity_key_trust(profile)?;
                    }
                }
                #[cfg(target_os = "linux")]
                qeli::web::tls::check_config_files(&cfg.web)
                    .map_err(|e| anyhow::anyhow!("{}: panel TLS: {}", path, e))?;
                // The supervisor also parses the external users database before it starts
                // the worker. `check-config` must apply the same admission rule.
                // Use the same runtime loader as supervisor and worker: a genuinely
                // missing file with no inline entries is a valid first-run empty DB;
                // unreadable or malformed files still fail.
                #[cfg(target_os = "linux")]
                server::load_users_db_for_runtime(&cfg).map_err(|e| {
                    anyhow::anyhow!(
                        "{}: users database '{}': {}",
                        path,
                        cfg.auth.users_file,
                        config::users::users_error_message(&e)
                    )
                })?;
                // Pre-flight the addressing against THIS host, so `check-config` on the
                // server answers the question that matters before a first start: would
                // this config cut me off the box? Reported (not `?`) because the verdict
                // is host-specific — checking a server's config from a laptop compares it
                // against the laptop's networking, where a "collision" means nothing.
                #[cfg(target_os = "linux")]
                if let Err(e) = server::preflight::run(&cfg) {
                    problems += 1;
                    eprintln!("{path}: would NOT start on this host — {e}");
                }
                #[cfg(not(target_os = "linux"))]
                let _ = &cfg;
            }

            // Keys nothing read: not a parse error, never surfaced at runtime,
            // and the reason a misspelling silently keeps the default.
            //
            // Keys removed in 0.7.12 because they never had any effect. An existing
            // config may still carry them, and calling those a "typo" would send the
            // operator hunting for a spelling mistake that isn't there. Name them for
            // what they are, and don't fail the check — deleting the line is optional
            // tidying, not a fix.
            // NB: `[logging] format` is deliberately absent. It is still parsed into
            // the config (it just isn't applied), so it never lands in unread_keys and
            // could never be reported here — listing it would promise a message that
            // can't happen. It is marked "not implemented" in CONFIG.md instead.

            let (retired, unknown): (Vec<_>, Vec<_>) = doc
                .unread_keys()
                .into_iter()
                .partition(|(section, key)| config::is_retired_key(section, key));

            if !retired.is_empty() {
                println!(
                    "{}: {} key(s) retired in 0.7.12 — they never had any effect:",
                    path,
                    retired.len()
                );
                for (section, key) in &retired {
                    println!("  {} {}", section, key);
                }
                println!("Safe to delete; leaving them changes nothing either way.");
            }

            if !unknown.is_empty() {
                problems += unknown.len();
                eprintln!(
                    "{}: {} key(s) that nothing reads — check the spelling:",
                    path,
                    unknown.len()
                );
                for (section, key) in &unknown {
                    eprintln!("  {} {}", section, key);
                }
                eprintln!("Unknown keys prevent startup; correct or remove the reported fields.");
            }

            // Values that were PRESENT but not understood. `unread_keys` above only finds
            // misspelled key NAMES; a key spelled correctly whose VALUE is junk was read,
            // so it never appears there — it only produced a log line the worker emits at
            // runtime, which `check-config` never saw. That is how a config containing
            // `kill_switch = ture` passed with "OK" and rc=0 while the kill-switch was
            // silently off. Reported and counted as a problem now. (S-15)
            let bad_values = doc.bad_values();
            if !bad_values.is_empty() {
                problems += bad_values.len();
                eprintln!(
                    "{}: {} value(s) present but not understood — the default was used instead:",
                    path,
                    bad_values.len()
                );
                for msg in &bad_values {
                    eprintln!("  {msg}");
                }
            }

            if problems == 0 {
                println!("{}: OK", path);
            } else {
                std::process::exit(1);
            }
        }

        Commands::ShowIdentity { config } => {
            #[cfg(target_os = "linux")]
            {
                let source = server::read_config_source(&config)?;
                let cfg: config::server::ServerConfig = config::parse_server_config(source.text())?;
                for profile in &cfg.profiles {
                    source.validate_identity_key_trust(profile)?;
                }
                println!(
                    "{:<14} {:<22} SERVER PUBLIC KEY (pin on client)",
                    "PROFILE", "BIND"
                );
                for p in &cfg.profiles {
                    let kp = server::load_or_generate_profile_key(p)?;
                    let hex: String = kp
                        .public
                        .as_bytes()
                        .iter()
                        .map(|b| format!("{:02x}", b))
                        .collect();
                    let bind = format!("{}://{}:{}", p.bind.transport, p.bind.address, p.bind.port);
                    println!("{:<14} {:<22} {}", p.name, bind, hex);
                }
            }
        }

        Commands::RotateIdentity { profile, config } => {
            #[cfg(target_os = "linux")]
            {
                let source = server::read_config_source(&config)?;
                let cfg: config::server::ServerConfig = config::parse_server_config(source.text())?;
                let p = cfg
                    .profiles
                    .iter()
                    .find(|p| p.name == profile)
                    .ok_or_else(|| {
                        anyhow::anyhow!("profile '{}' not found in {}", profile, config.display())
                    })?;
                source.validate_identity_key_trust(p)?;
                let kp = server::generate_profile_key(p)?;
                let hex: String = kp
                    .public
                    .as_bytes()
                    .iter()
                    .map(|b| format!("{:02x}", b))
                    .collect();
                println!(
                    "Rotated identity for profile '{}'.\nNew server public key:\n  {}",
                    profile, hex
                );
                eprintln!(
                    "Restart qeli for the new key to take effect, then set this value as\n  auth.server_public_key on clients of profile '{}' (else they get SERVER KEY MISMATCH).",
                    profile
                );
            }
        }

        Commands::AddClient {
            username,
            password,
            password_stdin,
            profiles,
            static_ip,
            static_ipv6,
            max_sessions,
            link,
            link_profile,
            host,
            config,
        } => {
            let password = read_password_arg(password, password_stdin)?;
            #[cfg(target_os = "linux")]
            {
                add_client(
                    username,
                    password,
                    profiles,
                    static_ip,
                    static_ipv6,
                    max_sessions,
                    link,
                    link_profile,
                    host,
                    config,
                )?;
            }
        }
        Commands::ShareLink {
            username,
            host,
            profile,
            label,
            reset,
            config,
        } => {
            #[cfg(target_os = "linux")]
            {
                share_link(username, host, profile, label, reset, config)?;
            }
        }
        Commands::SetWebPassword {
            username,
            password,
            password_stdin,
            no_enable,
            config,
        } => {
            let password = read_password_arg(password, password_stdin)?;
            #[cfg(target_os = "linux")]
            {
                set_web_password(username, password, !no_enable, config)?;
            }
        }

        Commands::InstallPolkit {
            unit,
            user,
            dry_run,
        } => {
            #[cfg(target_os = "linux")]
            {
                install_polkit(unit, user, dry_run)?;
            }
        }

        Commands::SetServiceUser {
            user,
            unit,
            dry_run,
        } => {
            #[cfg(target_os = "linux")]
            {
                set_service_user(user, unit, dry_run)?;
            }
        }

        Commands::Version { check } => {
            println!("qeli {}", env!("CARGO_PKG_VERSION"));
            if check {
                #[cfg(target_os = "linux")]
                {
                    // Opt-in, user-initiated, notification-only (see server::update docs):
                    // we print the update COMMAND for the operator to run — qeli itself
                    // never downloads or installs anything.
                    match server::update::check_latest().await {
                        Ok(rel) if rel.is_newer => {
                            println!("Update available: {} → {}", rel.tag, rel.url);
                            print_update_command();
                        }
                        Ok(_) => println!("You are on the latest version."),
                        Err(e) => {
                            eprintln!("Could not check for updates: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

/// The polkit rule text, templated for a given service `user` and systemd `unit`.
/// Mirrors the .deb's `debian/49-qeli.rules`, but lets a hand-install target a unit
/// or user named differently from the defaults.
#[cfg(target_os = "linux")]
fn validate_service_unit(unit: &str) -> anyhow::Result<()> {
    if unit.is_empty()
        || unit.len() > 255
        || !unit.ends_with(".service")
        || !unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@' | b':'))
    {
        anyhow::bail!(
            "invalid systemd service unit `{unit}`: expected a simple *.service name using only ASCII letters, digits, _, -, ., @ or :"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_service_user(user: &str) -> anyhow::Result<()> {
    let first_ok = user
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !first_ok
        || user.len() > 64
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        anyhow::bail!(
            "invalid service user `{user}`: expected a simple account name using only ASCII letters, digits, _, - or ."
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_admin_command(program: &str, args: &[&str], purpose: &str) -> anyhow::Result<()> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|error| anyhow::anyhow!("{purpose}: cannot run {program}: {error}"))?;
    if output.status.success() {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&output.stderr);
    anyhow::bail!(
        "{purpose}: {program} {} exited with {}: {}",
        args.join(" "),
        output.status,
        detail.trim()
    )
}

#[cfg(target_os = "linux")]
fn render_polkit_rule(user: &str, unit: &str) -> String {
    format!(
        "// polkit rule: allow the unprivileged `{user}` service user to restart its OWN\n\
         // systemd unit `{unit}` from the qeli web panel (\"Apply & Restart\"). Written by\n\
         // `qeli install-polkit`; the .deb ships an equivalent. Scoped narrowly: ONLY user\n\
         // `{user}`, ONLY manage-units on `{unit}`. No other privilege is granted.\n\
         polkit.addRule(function(action, subject) {{\n\
         \x20   if (action.id == \"org.freedesktop.systemd1.manage-units\" &&\n\
         \x20       subject.user == \"{user}\") {{\n\
         \x20       var unit = action.lookup(\"unit\");\n\
         \x20       if (unit == \"{unit}\") {{\n\
         \x20           return polkit.Result.YES;\n\
         \x20       }}\n\
         \x20   }}\n\
         }});\n"
    )
}

/// Implement `qeli install-polkit`: write the polkit rule that lets the non-root
/// service user restart its own systemd unit from the panel. Needed only for
/// non-.deb installs (the .deb ships the rule). Must run as root.
#[cfg(target_os = "linux")]
fn install_polkit(unit: String, user: String, dry_run: bool) -> anyhow::Result<()> {
    validate_service_unit(&unit)?;
    validate_service_user(&user)?;
    let dest = std::path::Path::new("/etc/polkit-1/rules.d/49-qeli.rules");
    let rule = render_polkit_rule(&user, &unit);

    if dry_run {
        println!(
            "# would write {} (user={user}, unit={unit}):\n",
            dest.display()
        );
        print!("{rule}");
        return Ok(());
    }

    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!(
            "install-polkit must run as root — retry with:\n  \
             sudo qeli install-polkit --unit {unit} --user {user}"
        );
    }

    let dir = dest.parent().expect("rule path has a parent");
    std::fs::create_dir_all(dir)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {}", dir.display(), e))?;
    qeli::util::write_atomic_private(dest, rule.as_bytes())
        .map_err(|e| anyhow::anyhow!("cannot write {}: {}", dest.display(), e))?;
    // World-readable, not secret — polkitd reads it (same mode the .deb installs).
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| anyhow::anyhow!("cannot protect {}: {}", dest.display(), e))?;

    println!("Installed polkit rule → {}", dest.display());
    println!("  user = {user}");
    println!("  unit = {unit}");
    println!(
        "polkitd picks this up automatically (no reload needed). Click \"Apply & Restart\" in the\n\
         panel again — or run `systemctl restart {unit}` — to apply your changes."
    );
    if user == "qeli" && unit != "qeli.service" {
        eprintln!(
            "note: your unit is not the default qeli.service. Make sure {unit} really runs as \
             User={user}."
        );
    }
    Ok(())
}

/// Repair writable daemon state without transferring administrator credentials/backups.
#[cfg(target_os = "linux")]
fn repair_service_state_ownership() -> anyhow::Result<()> {
    let links = std::path::Path::new("/etc/qeli/client-links");
    for path in [std::path::Path::new("/etc/qeli"), links] {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Err(error) if path == links && error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => anyhow::bail!(
                "refusing linked/non-directory state path: {}",
                path.display()
            ),
            Err(error) => {
                return Err(anyhow::anyhow!(
                    "cannot inspect {}: {error}",
                    path.display()
                ));
            }
        }
    }
    run_admin_command(
        "find",
        &[
            "-P",
            "/etc/qeli",
            "-path",
            "/etc/qeli/client-links",
            "-prune",
            "-o",
            "-name",
            "*.bak-*",
            "-prune",
            "-o",
            "-exec",
            "chown",
            "-h",
            "qeli:qeli",
            "{}",
            "+",
        ],
        "cannot hand daemon state back to the qeli service account",
    )?;
    if links.exists() {
        run_admin_command(
            "chown",
            &["-h", "root:root", "/etc/qeli/client-links"],
            "cannot protect installer credentials directory",
        )?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(links, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| anyhow::anyhow!("cannot protect {}: {error}", links.display()))?;
    }
    Ok(())
}

/// Implement `qeli set-service-user`: pick whether the systemd service runs as the
/// unprivileged `qeli` user (default) or as root, via a drop-in override so the choice
/// survives package upgrades. Must run as root. For `root` it writes User=root/Group=root;
/// for `qeli` it removes the override (the packaged unit already runs as qeli) and hands
/// daemon-state ownership back, preserving administrator receipts and backups.
#[cfg(target_os = "linux")]
fn set_service_user(user: String, unit: String, dry_run: bool) -> anyhow::Result<()> {
    validate_service_unit(&unit)?;
    let dir = format!("/etc/systemd/system/{unit}.d");
    let dropin = format!("{dir}/run-as.conf");
    let as_root = user == "root";

    let content = format!(
        "# Written by `qeli set-service-user root`. Runs {unit} as ROOT instead of the\n\
         # unprivileged `qeli` user — a compromise of the daemon then means root on the\n\
         # host (least privilege is lost). Revert with `qeli set-service-user qeli` (or\n\
         # delete this file). The packaged unit's hardening (ProtectSystem, NoNewPrivileges,\n\
         # a bounded capability set) still applies on top of root.\n\
         [Service]\n\
         User=root\n\
         Group=root\n\
         # Root must still read/update private state owned by the qeli account.\n\
         CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER\n\
         AmbientCapabilities=\n"
    );

    if dry_run {
        if as_root {
            println!("# would write {dropin}:\n{content}");
        } else {
            println!(
                "# would repair daemon state ownership (preserving installer credentials/backups),\n# then remove {dropin} \
                 (if present) → revert to the packaged default (User=qeli)"
            );
        }
        println!("# then: systemctl daemon-reload   (restart {unit} to apply)");
        return Ok(());
    }

    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!(
            "set-service-user must run as root — retry with: sudo qeli set-service-user {user}"
        );
    }

    if as_root {
        std::fs::create_dir_all(&dir).map_err(|e| anyhow::anyhow!("cannot create {dir}: {e}"))?;
        qeli::util::write_atomic_private(&dropin, content.as_bytes())
            .map_err(|e| anyhow::anyhow!("cannot write {dropin}: {e}"))?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dropin, std::fs::Permissions::from_mode(0o644))
            .map_err(|e| anyhow::anyhow!("cannot protect {dropin}: {e}"))?;
        println!("{unit} will run as ROOT (drop-in {dropin}).");
        println!("  WARNING: this removes privilege separation — a daemon compromise means root.");
        println!(
            "  Prefer this only when the qeli user cannot work (a kernel/container without\n\
             \x20 ambient capabilities), or to avoid the /etc/qeli ownership + polkit setup."
        );
    } else {
        // Do this BEFORE removing the root override. If ownership repair fails, the unit
        // keeps its last known-working root configuration instead of being switched to an
        // account that cannot read or update its own state.
        if unit == "qeli.service" {
            repair_service_state_ownership()?;
        }
        match std::fs::remove_file(&dropin) {
            Ok(_) => {
                println!("Removed {dropin} — {unit} reverts to the packaged default (User=qeli).")
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("No root override present — {unit} already runs as the qeli user.");
            }
            Err(e) => return Err(anyhow::anyhow!("cannot remove {dropin}: {e}")),
        }
    }

    run_admin_command(
        "systemctl",
        &["daemon-reload"],
        "systemd did not reload the updated service definition",
    )?;
    println!("Run `systemctl restart {unit}` to apply.");
    Ok(())
}

/// Resolve the password for `add-client` / `set-web-password`.
///
/// `--password-stdin` reads the FIRST LINE of stdin, so the secret never appears in
/// `/proc/<pid>/cmdline`, in `ps`, in the shell history, or in auditd's execve record — all
/// of which `--password <value>` puts it in, readable by every local account. A trailing
/// newline is stripped (so `echo -n` and `echo` both work) and nothing else is trimmed: a
/// password may legitimately begin or end with a space.
///
/// `None` from both means "generate one", which is the existing behaviour and the safest
/// default. (Audit 2026-08-04.)
fn read_password_arg(password: Option<String>, from_stdin: bool) -> anyhow::Result<Option<String>> {
    if !from_stdin {
        return Ok(password);
    }
    use std::io::BufRead;
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| anyhow::anyhow!("--password-stdin: cannot read stdin: {e}"))?;
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    if line.is_empty() {
        anyhow::bail!(
            "--password-stdin: stdin was empty — pipe the password in, e.g. `printf %s 's3cret' | qeli …`"
        );
    }
    Ok(Some(line))
}

/// Implement `qeli add-client`: append a user to the users file (Argon2-hashed
/// password) and optionally emit a `qeli://` share link for QR import.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn add_client(
    username: String,
    password: Option<String>,
    profiles: Option<String>,
    static_ip: Option<String>,
    static_ipv6: Option<String>,
    max_sessions: u32,
    link: bool,
    link_profile: Option<String>,
    host: Option<String>,
    config: PathBuf,
) -> anyhow::Result<()> {
    use config::users::UserEntry;

    // Resolve the users file from the server config.
    let source = server::read_config_source(&config)
        .map_err(|e| anyhow::anyhow!("cannot read server config {}: {}", config.display(), e))?;
    let server_cfg: config::server::ServerConfig = config::parse_server_config(source.text())?;
    let users_file = server_cfg.auth.users_file.clone();
    source.validate_users_file_trust(&server_cfg)?;

    let db = server::load_users_db_for_runtime(&server_cfg)?;
    if db.users.iter().any(|u| u.username == username) {
        anyhow::bail!(
            "user '{}' already exists in the users configuration",
            username
        );
    }
    server_cfg.ensure_inter_profile_account_unreferenced(&username)?;

    // Use the supplied password or generate a strong random one to print once.
    let (plaintext, generated) = match password {
        Some(p) if !p.is_empty() => (p, false),
        _ => (generate_password(20), true),
    };

    let profile_list: Vec<String> = profiles
        .as_deref()
        .map(|s| {
            s.split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut entry = UserEntry {
        username: username.clone(),
        created_at: UserEntry::creation_time_now(),
        usage_id: Some(UserEntry::new_usage_id()),
        static_ip,
        static_ipv6,
        enabled: true,
        max_sessions,
        profiles: profile_list,
        ..Default::default()
    };
    let uri = if link {
        let endpoint = host.as_deref().ok_or_else(|| {
            anyhow::anyhow!("--link requires --host (the server's public address)")
        })?;
        let profile = cli_share_profile(&server_cfg, link_profile.as_deref(), &entry)?;
        let (_, port) = config::share::supported_public_endpoint(endpoint, profile.bind.port)
            .map_err(anyhow::Error::msg)?;
        source.validate_identity_key_trust(profile)?;
        let key = server::load_or_generate_profile_key(profile)?;
        Some(server::share::build_uri(
            profile,
            endpoint,
            &username,
            &plaintext,
            key.public.as_bytes(),
            Some(format!("{}-{port}", profile.name)),
        )?)
    } else {
        None
    };
    entry.password_hash = qeli::crypto::hash_password(plaintext.as_bytes())
        .map_err(|e| anyhow::anyhow!("hashing failed: {e}"))?;
    // Keep a recoverable copy for panel reissue when the panel key is available.
    entry.password_enc = qeli::crypto::secret::optional_password_copy(&plaintext)?;

    let added = qeli::config::users::UsersDb::update_locked_checked(&users_file, |fresh| {
        // Re-check on the just-read state: the name may have appeared since.
        anyhow::ensure!(
            fresh.users.iter().all(|u| u.username != entry.username),
            "user '{}' already exists in {} (added concurrently)",
            username,
            users_file
        );
        fresh.users.push(entry);
        server::effective_users_from_external(&server_cfg, fresh.clone())?;
        Ok(())
    });
    if let Err(error) = added {
        if !qeli::util::atomic_write_was_published(&error) {
            anyhow::bail!("cannot write users file {users_file}: {error}");
        }
        eprintln!("Users file was saved, but durability could not be confirmed: {error}");
    }

    println!("Added client '{}' to {}", username, users_file);
    if generated {
        println!(
            "Generated password (store it securely; an Argon2 hash and a panel-encrypted recovery value are kept):\n  {}",
            plaintext
        );
    }
    eprintln!("Reload/restart qeli for the new user to take effect.");

    // Optional qeli:// share link (QR-friendly) for one-shot phone import.
    if let Some(uri) = uri {
        println!("\nShare link (qeli://) — paste into the app:\n{uri}");
    }

    Ok(())
}

/// Implement `qeli set-web-password`: hash (or generate) the panel admin
/// password and write `web.username` / `web.password_hash` (and `web.enabled`)
/// into the server config's `[web]` section, preserving the file's comments.
#[cfg(target_os = "linux")]
fn set_web_password(
    username: String,
    password: Option<String>,
    enable: bool,
    config: PathBuf,
) -> anyhow::Result<()> {
    // The panel uses this same sidecar lock around its read-modify-write.
    // Canonicalize so a CLI alias cannot acquire a different lock name.
    let config = std::fs::canonicalize(&config)
        .map_err(|e| anyhow::anyhow!("cannot resolve server config {}: {}", config.display(), e))?;
    let _file_write_guard =
        qeli::util::FileLock::acquire_timeout(&config, std::time::Duration::from_secs(5))?;
    let cfg_str = server::read_config_text(&config)
        .map_err(|e| anyhow::anyhow!("cannot read server config {}: {}", config.display(), e))?;
    // Validate the existing file parses before we touch it, so we never overwrite
    // a broken config (and so the [web] section we edit is well-formed).
    config::parse_server_config(&cfg_str).map_err(|e| {
        anyhow::anyhow!(
            "{} does not parse as a server config: {}",
            config.display(),
            e
        )
    })?;

    let (plaintext, generated) = match password {
        Some(p) if !p.is_empty() => (p, false),
        _ => (generate_password(20), true),
    };

    // Argon2id with a fresh random salt (same scheme as the web API / add-client).
    let password_hash = qeli::crypto::hash_password(plaintext.as_bytes())
        .map_err(|e| anyhow::anyhow!("hashing failed: {}", e))?;

    let mut updates: Vec<(&str, String)> = vec![
        ("username", username.clone()),
        ("password_hash", password_hash),
    ];
    if enable {
        updates.push(("enabled", "true".to_string()));
    }

    let new_cfg = config::set_section_keys(&cfg_str, "web", &updates);
    // Re-parse the edited config as a safety net before writing it back.
    config::parse_server_config(&new_cfg)
        .map_err(|e| anyhow::anyhow!("internal error: edited config no longer parses: {}", e))?;
    anyhow::ensure!(
        new_cfg.len() as u64 <= server::MAX_SERVER_INI_BYTES,
        "edited server config exceeds {} bytes",
        server::MAX_SERVER_INI_BYTES
    );
    qeli::util::write_atomic_private(&config, new_cfg.as_bytes())
        .map_err(|e| anyhow::anyhow!("cannot write {}: {}", config.display(), e))?;

    println!(
        "Web panel admin set: user '{}' in {}",
        username,
        config.display()
    );
    if generated {
        println!(
            "Generated password (store it now — only the hash is kept):\n  {}",
            plaintext
        );
    }
    if enable {
        println!("Web panel enabled (web.enabled = true).");
    } else {
        println!("NOTE: web.enabled left unchanged — set it true to serve the panel.");
    }
    eprintln!("Restart qeli for the change to take effect (e.g. systemctl restart qeli).");
    Ok(())
}

#[cfg(target_os = "linux")]
fn cli_share_profile<'a>(
    config: &'a config::server::ServerConfig,
    name: Option<&str>,
    user: &config::users::UserEntry,
) -> anyhow::Result<&'a config::server::ProfileConfig> {
    let profile = if let Some(name) = name {
        config
            .profiles
            .iter()
            .find(|profile| profile.name == name)
            .ok_or_else(|| anyhow::anyhow!("profile '{name}' not found"))?
    } else {
        let mut allowed = config
            .profiles
            .iter()
            .filter(|profile| user.allowed_on_profile(&profile.name));
        allowed
            .clone()
            .find(|profile| profile.enabled)
            .or_else(|| allowed.next())
            .ok_or_else(|| anyhow::anyhow!("no profile available for '{}'", user.username))?
    };
    server::share::check_access(user, &profile.name)?;
    Ok(profile)
}

/// Implement `qeli share-link`: re-issue an existing user's `qeli://` config without
/// retyping the password. Password resets are opt-in via `--reset`.
#[cfg(target_os = "linux")]
fn share_link(
    username: String,
    host: Option<String>,
    profile_name: Option<String>,
    label: Option<String>,
    reset: bool,
    config: PathBuf,
) -> anyhow::Result<()> {
    let source = server::read_config_source(&config)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {}", config.display(), e))?;
    let server_cfg: config::server::ServerConfig = config::parse_server_config(source.text())?;
    source.validate_users_file_trust(&server_cfg)?;
    let db = server::load_users_db_for_runtime(&server_cfg)?;
    let user = db
        .users
        .iter()
        .find(|user| user.username == username)
        .ok_or_else(|| {
            anyhow::anyhow!("user '{}' not found in the users configuration", username)
        })?;

    let profile = cli_share_profile(&server_cfg, profile_name.as_deref(), user)?;
    source.validate_identity_key_trust(profile)?;

    // Host: --host wins, else web.public_host — the same fallback the panel uses, so an
    // operator who set it once needn't repeat it per link.
    let host = host
        .filter(|h| !h.is_empty())
        .or_else(|| Some(server_cfg.web.public_host.clone()).filter(|h| !h.is_empty()))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no host: pass --host <addr> or set web.public_host (the server's public address)"
            )
        })?;
    // Validate before password recovery/reset. A malformed or unsupported endpoint must never
    // rotate a user's credentials and only then discover that no usable link can be emitted.
    let (_, port) = config::share::supported_public_endpoint(&host, profile.bind.port)
        .map_err(anyhow::Error::msg)?;

    let recovered = server::share::recover_password(user)?;
    let (plaintext, was_reset) = match recovered {
        Some(p) => (p, false),
        None if !reset => anyhow::bail!(
            "no recoverable password for '{}' (created before re-issue was supported, or the \
             key changed). Re-run with --reset to issue a NEW password — the config this user \
             is currently using will stop working.",
            username
        ),
        None if !profile.enabled => {
            anyhow::bail!(
                "enable profile '{}' before resetting the password",
                profile.name
            );
        }
        None => (generate_password(20), true),
    };

    let key = server::load_or_generate_profile_key(profile)?;
    let uri = server::share::build_uri(
        profile,
        &host,
        &username,
        &plaintext,
        key.public.as_bytes(),
        label.or_else(|| Some(format!("{}-{port}", profile.name))),
    )?;

    if was_reset {
        let hash = qeli::crypto::hash_password(plaintext.as_bytes())
            .map_err(|e| anyhow::anyhow!("hashing failed: {}", e))?;
        let encrypted = qeli::crypto::secret::optional_password_copy(&plaintext)?;
        let usage = server::usage::UsageStore::load_read_only(&server::usage::runtime_path()?);
        let warning = server::share::persist_password(
            &server_cfg,
            user,
            &profile.name,
            hash,
            encrypted,
            &usage,
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "cannot write users file {}: {e}",
                server_cfg.auth.users_file
            )
        })?;
        if let Some(warning) = warning {
            eprintln!("{warning}");
        }
        println!(
            "Password saved for '{username}'. It takes effect when the server reloads the users database.\nNew password: {plaintext}"
        );
        println!("Reload the running server to apply: systemctl reload qeli  (or restart it)");
    }
    println!("\nShare link (qeli://) — paste into the app:\n{uri}");
    Ok(())
}

/// Generate a random alphanumeric password of `len` characters.
fn generate_password(len: usize) -> String {
    use rand::prelude::*;
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut rng = rand::rng();
    (0..len)
        .map(|_| CHARSET[rng.random_range(0..CHARSET.len())] as char)
        .collect()
}

/// Direct the operator to the updater for the installed deployment.
#[cfg(target_os = "linux")]
fn print_update_command() {
    if let Some(command) = server::update::update_command(server::update::install_kind()) {
        println!("\nOn the Linux host, from the directory containing the Qeli updater:");
        println!("  {command}");
        println!("Instructions: https://github.com/litvinovtd/qeli/blob/main/docs/eng/manuals/OPERATIONS.md#3-upgrades-and-rollback");
    } else {
        println!("\nDownload it from the release page above.");
    }
}

fn print_response(resp: &str) {
    match serde_json::from_str::<serde_json::Value>(resp) {
        Ok(v) => {
            if v["ok"].as_bool().unwrap_or(false) {
                if let Some(msg) = v["message"].as_str() {
                    println!("OK: {}", msg);
                } else {
                    println!("OK");
                }
            } else {
                let err = v["error"].as_str().unwrap_or("unknown error");
                eprintln!("Error: {}", err);
                std::process::exit(1);
            }
        }
        Err(_) => println!("{}", resp),
    }
}

/// Print the `list-blocked` response as a table. The blocked list rides inside the
/// `message` field as a JSON array of {ip, failures, unblock_in_secs}.
fn print_blocked_list(resp: &str) {
    let v: serde_json::Value = match serde_json::from_str(resp) {
        Ok(v) => v,
        Err(_) => {
            println!("{}", resp);
            return;
        }
    };
    if !v["ok"].as_bool().unwrap_or(false) {
        eprintln!("Error: {}", v["error"].as_str().unwrap_or("unknown error"));
        std::process::exit(1);
    }
    let list: Vec<serde_json::Value> = v["message"]
        .as_str()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    if list.is_empty() {
        println!("No blocked IPs.");
        return;
    }
    let fmt_secs = |s: u64| {
        if s >= 60 {
            format!("{}m {}s", s / 60, s % 60)
        } else {
            format!("{}s", s)
        }
    };
    println!(
        "{:<20} {:<10} {:<14}",
        "IP ADDRESS", "FAILURES", "UNBLOCK IN"
    );
    println!("{}", "─".repeat(46));
    for b in &list {
        println!(
            "{:<20} {:<10} {:<14}",
            b["ip"].as_str().unwrap_or("-"),
            b["failures"].as_u64().unwrap_or(0),
            fmt_secs(b["unblock_in_secs"].as_u64().unwrap_or(0)),
        );
    }
}

fn print_list_clients(resp: &str) -> anyhow::Result<()> {
    let v: serde_json::Value = serde_json::from_str(resp)?;
    if !v["ok"].as_bool().unwrap_or(false) {
        let err = v["error"].as_str().unwrap_or("unknown error");
        anyhow::bail!("Error: {}", err);
    }

    let clients = match v["clients"].as_array() {
        Some(c) => c,
        None => {
            println!("No clients connected.");
            return Ok(());
        }
    };

    if clients.is_empty() {
        println!("No clients connected.");
        return Ok(());
    }

    // Таблица вывода
    // New observability columns are appended so existing column positions stay stable for
    // anyone who already parses this output.
    println!(
        "{:<14} {:<12} {:<22} {:<9} {:<10} {:<10} {:<9} {:<20} {:<8}",
        "USERNAME", "IP", "SOURCE", "UPTIME", "SENT", "RECV", "BW LIMIT", "CLIENT", "DROPS"
    );
    println!("{}", "─".repeat(122));

    for c in clients {
        let username = c["username"].as_str().unwrap_or("-");
        let ip = c["ip"].as_str().unwrap_or("-");
        let peer = c["peer"].as_str().unwrap_or("-");
        let secs = c["connected_secs"].as_u64().unwrap_or(0);
        let bytes_sent = c["bytes_sent"].as_u64().unwrap_or(0);
        let bytes_recv = c["bytes_recv"].as_u64().unwrap_or(0);
        let bw = c["bandwidth_limit_mbps"].as_u64().unwrap_or(0);
        let dropped = c["dropped"].as_u64().unwrap_or(0);
        // Self-reported by the client and validated server-side (`protocol::ctrl`); "-" is
        // a client that predates the report, one that has not sent it yet, or one whose
        // report was refused. Shown as a label — it proves nothing about what is actually
        // running.
        let client = match (c["client_version"].as_str(), c["client_platform"].as_str()) {
            (Some(v), Some(p)) => format!("{v}/{p}"),
            (Some(v), None) => v.to_string(),
            _ => "-".to_string(),
        };

        let uptime = format_duration(secs);
        let sent = format_bytes(bytes_sent);
        let recv = format_bytes(bytes_recv);
        let bw_str = if bw == 0 {
            "unlimited".to_string()
        } else {
            format!("{} Mbps", bw)
        };

        println!(
            "{:<14} {:<12} {:<22} {:<9} {:<10} {:<10} {:<9} {:<20} {:<8}",
            username, ip, peer, uptime, sent, recv, bw_str, client, dropped
        );
    }

    Ok(())
}

fn format_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{}s", secs)
    } else if secs < 3600 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / 1024.0 / 1024.0)
    } else {
        format!("{:.2} GB", bytes as f64 / 1024.0 / 1024.0 / 1024.0)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{validate_service_unit, validate_service_user};
    use qeli_core::config::set_section_keys;

    #[test]
    fn cli_share_failures_leave_inline_users_and_external_file_untouched() {
        let dir = std::env::temp_dir().join(format!(
            "qeli-cli-share-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let config = dir.join("server.conf");
        let users = dir.join("users.conf");
        let key = dir.join("profile.key");
        let ini = format!(
            "[auth]\nusers_file={}\n[profile:tcp]\nbind.port=443\nidentity_key={}\n\
             [user:alice]\npassword_hash=original\nprofiles=tcp\n",
            users.display(),
            key.display(),
        );
        std::fs::write(&config, &ini).unwrap();
        std::fs::write(&key, "corrupt").unwrap();
        let host = || Some("fixture.invalid".to_owned());
        let add = |name: &str, password: String, link| {
            super::add_client(
                name.to_owned(),
                Some(password),
                None,
                None,
                None,
                0,
                link,
                None,
                host(),
                config.clone(),
            )
        };
        assert!(add("alice", "fixture-password".into(), false)
            .unwrap_err()
            .to_string()
            .contains("already exists"));
        assert!(add("bob", "fixture-password".into(), true).is_err());
        let share =
            |label| super::share_link("alice".into(), host(), None, label, true, config.clone());
        let error = share(None).unwrap_err().to_string();
        assert!(error.contains("key"), "{error}");
        std::fs::write(&key, [7; 32]).unwrap();
        let error = add("bob", "x".repeat(1500), true).unwrap_err().to_string();
        assert!(error.contains("AUTH datagram"), "{error}");
        let error = share(Some(" ".repeat(90_000))).unwrap_err().to_string();
        assert!(error.contains("256 KiB"), "{error}");
        assert!(!users.exists());
        assert_eq!(std::fs::read_to_string(&config).unwrap(), ini);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn untrusted_logging_file_is_ignored_before_logger_initialization() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "qeli-log-trust-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let config = dir.join("server.conf");
        let target = dir.join("unwanted.log");
        std::fs::write(
            &config,
            format!("[logging]\nfile = {}\nformat = json\n", target.display()),
        )
        .unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o666)).unwrap();
        let (_, file, _, format) = super::peek_logging(&config);
        assert!(file.is_none());
        assert_eq!(format, "json");
        assert!(!target.exists());
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (_, file, _, format) = super::peek_logging(&config);
        assert_eq!(file.as_deref(), target.to_str());
        assert_eq!(format, "json");
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn ups() -> Vec<(&'static str, String)> {
        vec![
            ("username", "admin".to_string()),
            ("password_hash", "$argon2id$HASH".to_string()),
            ("enabled", "true".to_string()),
        ]
    }

    #[test]
    fn replaces_active_keys_in_web_and_preserves_comments_and_other_sections() {
        let cfg = "\
[auth]
# password_hash here means the algorithm, must NOT be touched
password_hash = argon2id

[web]
enabled = false
# password_hash = $argon2id$OLD  (commented example — leave as comment)
username = old
secure_cookie = true
";
        let out = set_section_keys(cfg, "web", &ups());
        // [auth] algorithm line untouched
        assert!(out.contains("password_hash = argon2id"));
        // [web] active keys replaced in place
        assert!(out.contains("enabled = true"));
        assert!(out.contains("username = admin"));
        assert!(!out.contains("username = old"));
        // commented example preserved verbatim
        assert!(out.contains("# password_hash = $argon2id$OLD"));
        // a fresh active password_hash added (flushed at end of [web] section)
        assert!(out.contains("password_hash = $argon2id$HASH"));
        // unrelated [web] key kept
        assert!(out.contains("secure_cookie = true"));
    }

    #[test]
    fn appends_web_section_when_absent() {
        let cfg = "[auth]\nusers_file = /etc/qeli/users.json\n";
        let out = set_section_keys(cfg, "web", &ups());
        assert!(out.contains("[web]"));
        assert!(out.contains("username = admin"));
        assert!(out.contains("password_hash = $argon2id$HASH"));
        assert!(out.contains("enabled = true"));
        // original content preserved
        assert!(out.contains("users_file = /etc/qeli/users.json"));
    }

    #[test]
    fn web_is_last_section_keys_flush_at_eof() {
        let cfg = "[web]\nbind = 0.0.0.0:8080\n";
        let out = set_section_keys(cfg, "web", &ups());
        assert!(out.contains("bind = 0.0.0.0:8080"));
        assert!(out.contains("password_hash = $argon2id$HASH"));
        // no duplicate [web] header
        assert_eq!(out.matches("[web]").count(), 1);
    }

    #[test]
    fn administrative_names_cannot_escape_paths_or_polkit_strings() {
        for unit in ["qeli.service", "qeli@edge-1.service", "vpn:test.service"] {
            validate_service_unit(unit).expect("ordinary systemd service name");
        }
        for unit in [
            "../qeli.service",
            "qeli.timer",
            "qeli\".service",
            "qeli\\x2f.service",
        ] {
            assert!(
                validate_service_unit(unit).is_err(),
                "accepted unsafe unit {unit:?}"
            );
        }

        for user in ["qeli", "qeli-worker", "svc.qeli", "_qeli"] {
            validate_service_user(user).expect("ordinary service account name");
        }
        for user in ["-qeli", "qeli\" || true", "qeli/service"] {
            assert!(
                validate_service_user(user).is_err(),
                "accepted unsafe user {user:?}"
            );
        }
    }
}
