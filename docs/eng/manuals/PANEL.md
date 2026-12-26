# qeli web panel — installation & usage

> **Documentation status:** current development tree **0.8.8**; planned full-IPv6 release **0.8.8**;
> package version covered by this guide **0.8.8**.
> `qeli --version` reports the version of the binary actually installed.
> See [GitHub Releases](https://github.com/litvinovtd/qeli/releases) for package availability and publication status.
> Links to this version's files work after its publication.

The daemon's built-in admin UI: profiles, users/groups, live clients, identity
keys and `qeli://` link/QR issuance. It runs **inside** `qeli server` (the
supervisor process) and manages everything through the same config / users file
and the control socket.

- **Self-contained:** CSS/JS/fonts are embedded in the binary and served from
  `/assets/*` — **no runtime CDN**, so the panel works on an air-gapped server.
- **Stack:** `axum` + `alpine.js`; REST `/api/*`; the session is a stateless HMAC
  cookie. Its signing key is derived with HKDF from a separate random secret,
  the admin password hash and the session-revocation generation.
- **Languages:** RU/EN dropdown at the bottom of the sidebar (default English;
  the choice is remembered in the browser).

The Tailwind 4 stylesheet targets Safari 16.4+, Chrome/Chromium 111+
and Firefox 128+. These are upstream minimum requirements, not evidence that
every browser/version has been tested. See the
[upstream compatibility guide](https://tailwindcss.com/docs/upgrade-guide).

> Full `[web]` key reference — [CONFIG.md](CONFIG.md#web-panel-web). This page is
> how to bring it up and how to use it.


Failed background reads double the interval up to 60 seconds; a successful read
resets the consecutive failure count and delay. Three consecutive failures of one
poll pause every background poll on the page until Resume auto refresh is clicked.
Returning to the tab does not resume this pause. Hidden tabs do not poll; manual
refresh remains available. API reads have a 15-second timeout.

Share/QR profile selectors label disabled profiles. The first enabled profile is
preferred; a disabled one remains selectable for preparing configuration, but it
will accept connections only after being enabled and the server restarted.

---

## 1. Install / enable

The panel is configured by the server config's `[web]` section. Minimum for safe
access **over a public IP**:

```ini
[web]
enabled = true
# or a specific public IP (an IP is better for the self-signed SAN)
bind = 0.0.0.0
port = 8080
username = admin
# REQUIRED on EVERY bind, loopback included — empty = the panel refuses to start
password_hash = $argon2id$v=19$m=...$...
# native HTTPS (rustls); self-signed cert auto-generated. Then open https://, not http://
tls = true
# (optional) source allowlist. Omitted, empty, or "" = any source.
# allowed_ips = 203.0.113.4, 10.0.0.0/8
# (optional) share-link host; also an allowed CSRF origin
public_host = vpn.example.com
# (optional) extra browser origins for LAN/domain/proxy access without it the panel loads but POST (login/saves) 403s
# allowed_origins = 192.168.88.8:8080
```

After a server restart the panel is at **`https://<bind>:<port>`**.

### Admin password (required)

The server stores only the **argon2id hash** (`web.password_hash`), never the
plaintext. **Fail-closed:** with an empty `password_hash` the panel **refuses to
start on ANY bind, loopback included** (logs an error; the VPN `:443` keeps
running — it's a separate process). Before 0.7.12 a loopback bind was exempt and
served an OPEN panel, which meant full admin for every local process and for any
SSRF on the host; if that is genuinely wanted it now has to be asked for by name
with `web.insecure_no_auth = true`, and the server warns at startup. Ways to set
the hash:

- **`qeli set-web-password` CLI (easiest — for a fresh install with no panel
  access yet):** generates/hashes the password, writes `web.username`/`password_hash`
  straight into the config (preserving comments) and enables the panel:
  ```bash
  qeli set-web-password                    # random password, printed once
  qeli set-web-password --password 'PASS'  # your own password
  qeli set-web-password --username admin --password 'PASS' --no-enable   # creds only
  qeli set-web-password --config /etc/qeli/server.conf                   # default path
  ```
  Then `systemctl restart qeli` (the password is shown only at generation time).
- **In the panel:** Config → Web → "Set admin password" (type a password → it's
  hashed into the field → Save) — once you already have access and want to rotate it.
  A panel save of the `[web]` settings (admin password/username, IP allowlist, CSRF
  origins) takes effect **immediately, without a restart** when the response reports
  `web_settings_applied: true` — a password change also invalidates the current session.
  If false, the INI is saved but the previous panel settings remain active; the response
  warns about it. Socket-bound fields (`bind`/`port`/`tls`) still need a full restart. (The `set-web-password` CLI above is a separate process,
  so it does need the restart.)
- **`argon2` CLI (manual):** `printf '%s' 'YOUR_PASSWORD' | argon2 "$(head -c12 /dev/urandom|base64)" -id -t 3 -m 15 -p 1 -e`
- **Via API** (only when the panel is already reachable — i.e. a password is already
  set, or `web.insecure_no_auth = true`; on a fresh install with no password the panel
  is not running, so use `qeli set-web-password` above instead):
  `curl -s localhost:8080/api/hash-password -H 'Content-Type: application/json' -d '{"password":"..."}'`

### TLS (`tls = true`)

The panel terminates HTTPS itself (rustls, `ring` provider) — no reverse proxy
needed.

- **Self-signed (default):** with empty `tls_cert`/`tls_key` a cert is generated
  at startup and persisted to `/etc/qeli/web-tls-cert.pem` +
  `/etc/qeli/web-tls-key.pem` (key `0600`); the SAN covers the `bind`
  address/IP, `localhost`, `127.0.0.1`. Browsers warn once (traffic is still
  encrypted) — accept/pin it.
- **Your own cert** (no warning, needs a domain):
  ```ini
  tls = true
  tls_cert = /etc/letsencrypt/live/vpn.example.com/fullchain.pem
  tls_key  = /etc/letsencrypt/live/vpn.example.com/privkey.pem
  ```
- Each PEM must be a regular file no larger than 4 MiB. Symlinks to regular
  files, including Let's Encrypt's, remain supported. FIFOs and other special
  files are rejected without waiting. If only one auto-generated file remains,
  the panel refuses HTTPS and preserves it: restore the other file from backup,
  or remove **both** files to deliberately generate a new pair.
  `qeli check-config` validates an existing pair with the same TLS loader. When
  the auto-generated pair does not yet exist, it permits first startup without
  creating files. An explicit TLS path requires a trusted server INI: a regular
  file owned by root or the effective UID, with no group/world write or symlink.
  With TLS files outside `/etc/qeli`, panel Backup returns HTTP 409; back up
  the external pair separately.
- With `tls = true` the session cookie automatically gets `Secure`.

> Alternative to publishing: keep `bind = 127.0.0.1`, `tls = false` and reach the
> panel **over an SSH tunnel** (`ssh -L 8080:127.0.0.1:8080 root@server`). Then
> TLS isn't needed — SSH encrypts the transport.

### IP allowlist (`allowed_ips`)

The strongest barrier for a public bind: a list of CIDRs / bare IPs allowed to
reach the panel; everyone else gets `403`. Edit it in Config → Web → "Source-IP
allowlist". **Include your own current IP**, or you'll 403 yourself.

**How to allow access from everywhere.** Choose one of the three alternatives below. They are equivalent — surrounding quotes are
stripped by the config parser, so `""` is simply an explicit way to write "empty":

```ini
# allowed_ips = …    ; key omitted entirely
# present but empty
allowed_ips =
# identical to the line above
allowed_ips = ""
```

With no entries there is no IP filter and security rests on TLS + password + rate-limit.

> **A bare `403` when merely OPENING the panel is always this allowlist.** It is applied
> to every route (pages, assets, API) and returns a 403 with an EMPTY body. CSRF cannot
> cause it: that check exempts `GET`/`HEAD`/`OPTIONS`, and its 403 carries a text body
> naming the rejected origin.
>
> **Gotcha — duplicate keys are folded.** Every `allowed_ips` line in `[web]` is merged
> into ONE list (not "last one wins"). A leftover `allowed_ips = 1.2.3.4` earlier in the
> section keeps the filter active even though the line you are editing looks empty. When a
> 403 makes no sense, `grep -n allowed_ips /etc/qeli/server.conf` and confirm with the
> startup log: `Web panel source-IP allowlist active (N entries)` — no such line = no filter.
> A rejected request is logged as `panel: blocked request from <ip> (not in web.allowed_ips)`.

### Accessing over a LAN IP, domain or reverse proxy (CSRF origins)

To stop a malicious page from making a logged-in admin submit a request, the panel
accepts **mutating** requests (the login POST and every save) only when the browser
`Origin`/`Referer` matches an allowed host. **Allowed by default:** the `bind` address
and loopback (`127.0.0.1` / `localhost` / `[::1]`).

So if you open the panel on a **LAN IP, a domain, or behind a reverse proxy** (anything
other than loopback), the page loads (`GET /login` → `200`) but `POST /login` and every
save return **`403`**. The 403 body now names the rejected origin and tells you exactly what
to add; the log also shows `CSRF: rejected POST … (origin/referer=…)`.

Fix — add that address to the allowed origins in `[web]`, then `systemctl restart qeli`:

```ini
[web]
# your LAN IP / domain — host or host:port
allowed_origins = 192.168.88.8:8080
# public_host is also accepted as an origin; a host with no port also matches the bind port
```

Or, without editing the config, reach the panel over an SSH tunnel to loopback (always
allowed): `ssh -L 8080:127.0.0.1:8080 root@<server>` → open `https://127.0.0.1:8080` and
accept the expected hostname warning for the installer-generated certificate. Use `http://`
only when `web.tls = false` was explicitly configured.

**Behind a reverse proxy at a sub-path** (e.g. `https://host/qeli/` instead of the domain
root): set `base_path = /qeli` in `[web]` and proxy the prefix through **without** stripping
it. The panel then re-roots all its assets, API calls and redirects under the prefix and
honors `X-Forwarded-Prefix`. Full nginx example — see "Reverse-proxy sub-path" in
[CONFIG.md](CONFIG.md).

### What else is enforced (automatically)

- **Security headers** on every response: HSTS (when `tls`), `X-Frame-Options:
  DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, CSP (same-origin).
- **CSRF** — mutating requests (the login POST and every `/api/*` save) are checked
  against `Origin`/`Referer`; only the `bind`, loopback and configured origins are
  accepted (see "Accessing over a LAN IP, domain or reverse proxy" above).
- **Anti-brute-force** — hard lockout per source IP + per-username tarpit (you
  can't lock someone else's account by guessing their name).
- **Session** — `HttpOnly; SameSite=Strict; Path=/` cookie (+`Secure` under TLS),
  HMAC-signed with a key derived from a separate signing secret, the password
  hash and the revocation generation. Changing the password or revoking all
  sessions invalidates existing tokens. With `web.persist_session_key = true`
  (the default), the secret is stored in a file with mode `0600`; with it disabled,
  or if the file cannot be used, a process-local secret ends sessions on restart.

---

## 2. Usage

### Login
`https://<bind>:<port>` → user `admin` + password. A **language dropdown** (RU/EN)
sits at the bottom of the sidebar (and in the corner of the login page).

### Dashboard
- **Quick start** — mode tiles (REALITY / HTTPS-fake-tls / Obfuscated / QUIC):
  one click builds a ready profile (TUN/NAT/DNS/pool/obfuscation), applies it and
  restarts the server. Presets ship the curated **stealth posture** — Poisson
  flow-shaping instead of the ~15s heartbeat beacon, MTU 1400, and stream bonding
  on the TCP modes.
  **Mobile / LTE:** the large post-quantum handshake can black-hole behind a
  sub-1500 path MTU; on the server apply the OS tuning (outer-port MSS clamp + BBR /
  PMTU probing) — see [CONFIG.md](CONFIG.md) → "sysctl + iptables". The
  `install-qeli-server.sh` installer does this automatically.
- **Live clients** — who's connected (profile, IP, peer, client build, uptime, traffic,
  limit), with **End session** and **Set bandwidth**. Per-profile filter, configurable auto-refresh (10s by default).
  The **Client** column shows the version and platform each session reports over the
  tunnel (e.g. `0.7.14 android`) — the quick answer to "who still has to update". A dash
  means the client does not report one: every build that predates the feature, and the
  GUI clients until they ship the frame. The value is **self-reported and not verified** — any
  authenticated peer can claim any string, so read it as a label, never as proof of what
  is actually running.

### Host & tunnel metrics on the Dashboard
The two cards at the top of the page refresh **every 2 s** (polling pauses while the
browser tab is hidden and resumes on return unless the shared error pause is active).
The numbers come from the
supervisor's sampler, which reads cheap `/proc` counters and the worker's aggregate byte
totals **once a second** and keeps a 300-point ring buffer (= 5 minutes). The endpoints
are `/api/system` (latest snapshot) and `/api/metrics` (the history the chart draws) —
nothing parses `/proc` per request.

- The header displays CPU, RAM, disk and data-plane worker RSS with load-dependent
  colours. Select a resource to switch its graph.
- **Traffic and load** switches between VPN, WAN and resource graphs with current
  and peak values. WAN accounts for the host's physical interfaces rather than the
  tunnel traffic.
- The compact overview shows profile readiness, sessions, direct pairs, losses
  over the past 60 seconds and roaming. Connection tabs separate incoming,
  outgoing and direct connections. Accounted traffic includes persisted counters
  from disconnected users. Select the status refresh interval in the header
  (5/10/15/30/60 s). Unavailable data is not displayed as zero. Returning to the
  tab, waking the browser or resuming polling requests a fresh snapshot; inbound
  session actions remain disabled until it is available. Freshness accounts for
  the chosen interval and the response budget. A pending kick blocks another
  kick for the same account and profile.

### Statistics history

Open **Settings → Statistics** at the bottom of the sidebar. Recording is
disabled by default. When enabled, Qeli stores historical observations in
the separate local SQLite database `/var/lib/qeli/statistics.sqlite3`.
Use an individual absolute `QELI_STATISTICS_FILE` for multiple instances.
Keep this database, which contains user names and diagnostic data, in a
private directory on persistent storage.

The live five-minute chart works independently of recording. The chart
offers 5 and 15 minutes, 1, 6 and 24 hours; longer windows display averaged
values while retaining peaks. Default retention: second-level metrics for
1 hour, minute-level metrics for 30 days, five-minute metrics for 365 days;
five-minute user traffic for 30 days, daily user aggregates for 365 days,
and completed sessions for 30 days. All retention periods are configurable.
Disabling recording retains existing data; expired rows are pruned only
while recording is enabled.

VPN and WAN rates retain their measured precision before SQLite aggregation;
the graph formats the values only for display. Previously quantized history is
not reconstructed. If the current host snapshot is unavailable, stored history
and its point inspection remain available; a failed history refresh retains the
last successful window and marks it as stale.

Settings saves are conditional on the revision read when the dialog was opened.
If another administrator changes the settings, reload and review the new values
before saving again. In particular, a stale dialog cannot silently re-enable recording.

**Settings → Statistics → Storage limit** allows 16–4096 MiB for the SQLite main
database, independent of retention. An empty field inherits
`QELI_STATISTICS_MAX_MIB` or 256 MiB if unset. An explicit setting persists
in SQLite and takes precedence over that environment default. The current
database size and separate WAL size are shown in the dialog.
Near the limit, Qeli recycles space by deleting the oldest statistical rows
across host metrics, user rollups and completed sessions in bounded batches.
The retention periods are therefore maxima, not guaranteed history lengths;
the panel warns when capacity-based eviction has occurred. Freed pages are
reused. Shrinking an existing larger database is not instantaneous, and old
database formats may need an offline SQLite vacuum to reduce the physical file.
If cleanup cannot make enough room, the filesystem has less than 64 MiB free,
or a 32 MiB WAL cannot be checkpointed, history writes can pause. These checks
apply to both processes; leave extra disk space for WAL and in-progress writes.
Authoritative traffic accounting and quotas are never reclaimed.

Completed session history stores the profile, observed start/end time and
final byte totals after all session writers have stopped. A crash, full
telemetry queue or inaccessible database may leave gaps. Existing traffic
accounting and quotas are independent; direct peer traffic is not counted by
the server. User aggregates reflect sampled increments of persisted counters,
not billing records. The initial snapshot excludes prior usage. Counters
created after a successful snapshot include their first interval when the
creation time is known. Legacy counters still need a baseline.
Counter resets are marked as discontinuities. The
configuration archive excludes the history database; back it up separately
with a consistent SQLite snapshot.

In **Statistics → Users**, select a relative period, specific calendar month,
or inclusive custom dates (up to 730 calendar days). Leave the user filter
empty for overall statistics, or select one or several current users for a
personal or comparative report. The chosen users scope the summary, chart
and report. The chart can show either direction or total traffic, the entire
range or just recorded intervals, and can group observations independently
of the report. Chart granularity is reduced automatically for long ranges.
In **Settings → Statistics → Report time zone**, select a UTC offset from
−12:00 to +14:00 in 15-minute increments (UTC by default). Reports use that
offset for calendar boundaries and session timestamps, with no automatic
daylight-saving changes. The report heading shows the active offset once.

Choose **By user**, **By period** or **Users by period**. Explicit daily,
weekly or monthly report grouping is not reduced on long ranges; the server
paginates the rows instead. For rolling 24-hour history, hourly grouping is
also available. UTC calendar reports use the original daily archive; other
offsets use new quarter-hour and still available five-minute observations.
Quarter-hour records have the same maximum retention as daily history and
are subject to the same storage cap. Older UTC-only daily totals cannot be
reconstructed exactly; choose **Show UTC archive** to view those records.
Rolling 24-hour reports read five-minute observations. Search and table sorting only affect
the rows. Select a username to open its traffic and completed sessions; a
user/period row opens precisely that interval.

**Download report (CSV)** exports all matching rows rather than only the
visible page, with UTC timestamps, exact byte and second counts, and blank
cells for missing traffic. A report above 100,000 rows or 16 MiB is refused
without partial output; narrow the date range or select fewer users.
Statistics follows the shared status-refresh interval in the header. The
current range advances on the first page; historical ranges and subsequent
pages keep their end time. Background updates do not interrupt CSV export.
The server-clock end is pinned while paging and exporting. Only current
account incarnations are included. Session duration is the sum of recorded
completed sessions' durations, not unique online time. Missing traffic is
not zero. The month selector lists recorded months for the current scope.
Personal history has its own month list and does not change the overall report.

In a personal report, **Sessions** lists profiles across the entire period,
including those missing from the current page. The server filters completed
sessions before counting, summing durations, sorting and returning one page.
These filters do not change the traffic chart. Saving retention settings
preserves the period. Changing the report offset recalculates calendar boundaries.

In **Statistics → Profiles**, choose **By profile**, **By period** or **Sessions**.
The server groups completed sessions by their end time. This differs from
observed user traffic and excludes active sessions. A profile with no matching
sessions stays selected and yields an empty report. Both reports support
sorting by column, paging, and CSV export of all matching rows. Profile CSV
uses Unix seconds and records the report offset in minutes.

The read-only integration endpoints require an administrator token:
`GET /api/v1/statistics/users`, `GET /api/v1/statistics/profiles` and their
`/export` variants, plus `GET /api/v1/statistics/sessions/{username}`.
For sessions use an exact `profile`, `duration` (`all`, `short` under 60 s,
`medium` 60–599 s or `long` from 600 s) and `sort` (`newest` by default,
`oldest`, `duration` or `traffic` for combined bytes descending). The response
includes all period `profiles` and filtered `matching_count` and `duration_secs`.
Keep the filters and `until` when changing `offset`. Use `traffic=false` to skip
reloading chart data.
Session offsets stop at 100,000. The count still includes every match. Narrow
the date range or filters if another page would exceed that limit. The profile
calendar lists months with completed sessions for the selected profile and users.
User search accepts up to 256 Unicode code points. CSV export stays disabled
until the report reflects the search.

User, profile and personal session reports expose `session_quality` and
`capacity_eviction`. The warning links to **Settings → Diagnostics**. These
are recorder and storage indicators, not proof of missing data in the selected
range. Traffic uses decimal KB, MB and GB; memory and file sizes use KiB,
MiB and GiB.

Use the returned `until` and `utc_offset_minutes` for subsequent pages and
exports. The export endpoints return CSV in the JSON field `csv`.
If the users overview returns a `snapshot`, pass it with the same filters,
grouping and sort order. The snapshot freezes results as observed at query
time for up to 15 minutes. Request a fresh overview after eviction or a
server restart. Without the handle, background writes may change totals.
On `snapshot_expired:true` the panel retries once without the expired handle.
If this happens during export, review the new report and request CSV again.
See [OpenAPI](../../api/openapi.yaml) for query parameters and examples.

**Settings → Diagnostics** shows the actual restart-permission probe timestamp
and whether the result was cached. A manual recheck becomes available after
the shared ten-second cooldown. The checks never restart the service or change
permissions; a stale or incomplete statistics writer is indicated separately.

### Status

The profile overview includes server-side UDP socket and TUN write drops,
internal queue/pool drops, fragment counts, granted socket buffers, and TUN queue
peaks. After two samples from the same worker, the loss rows show deltas over
the sampled window, up to 60 seconds. The Direct Peer search covers usernames,
VPN addresses and advertised LAN prefixes. Its path totals count directions
using fresh reports. From **Dashboard → Connected clients**, select a TCP
client’s name to inspect Linux socket RTT, acknowledged bitrate, queued bytes,
retransmissions and the latest candidate outcome. The bitrate is measured on the
TCP carrier.

**Status** shows worker availability, the last update, active sessions,
profiles needing attention and packets dropped by the server in the last 60 seconds. Find a profile by
name, address, port or protocol. Select **Needs attention** to show profiles with
warnings and enabled profiles whose worker is unavailable. The loss warning clears
when there are no drops in the 60-second window, even if sessions are still open.
The window includes drops from closed sessions. Critical errors do not expire on
a timer; the running total for current sessions remains in the profile overview.
**No active sessions** describes the session count.
An enabled profile whose listeners are not ready appears as unavailable even if
the worker is serving other profiles.
The address and port come from the saved configuration. **Direct pairs** counts
each pair of active client sessions once if at least one direction has a fresh
report of a direct UDP or TCP path. A dash means the metric is unavailable.

Select a profile name to open its diagnostics. **Overview** shows warnings,
session counters and the UDP receive queue when telemetry is available. The p95
estimate is an upper bound for queue wait inside the server. **Configuration**
shows tunnel, routing, DNS, masking and buffer settings. In **Direct peers**, you
can inspect effective policy, paths and grants and pause or resume a pair.

The page polls at the header interval and suspends background polling in a hidden
browser tab. On a read error, the page marks the retained snapshot as stale.
When polling is paused or the loss snapshot expires, the last-60-seconds card
shows a dash and old losses no longer put a profile in **Needs attention**.
While the worker is unavailable, live counters show a dash.

The status API and the Status page share asynchronous iptables discovery. If the tool is
not found in standard system directories, its PATH `--version` probe has 15 seconds
including waiting for a slot. At most four such async iptables/ip6tables probes run
at once, including Quick Start IPv6 discovery. These two pages skip the probe when
no profile requests NAT. `Could not verify iptables availability` reports a failed
check, such as timeout or denied access; the Status page presents it as a warning.
Confirmed tool absence remains critical. Finding the tool does not verify NAT rules.
[Responsiveness checks and limitations](../reports/audit-0.8.2/AUDIT-Q05-HEALTH-PROBES.md).

The projection selects safe fields individually: obfs/reality credentials, passwords, identity
private keys and session keys are never returned by `/api/transport/health`.

**Direct peer configuration.** In **Config → Routing**, the operator can allow direct connections and IPv4 LAN routing on a supported TUN profile. Both endpoints consent in their own profiles. Open a profile on **Status** and select **Direct peers** to compare its configured policy with the worker's active state. The list shows outstanding invitations and grants, VPN addresses, direct LAN prefixes, remaining lifetime and renewals. Under **Recent direct-peer refusals by pair**, the panel shows the accounts, VPN addresses and reason when both leases are still active. A grant authorizes a path. Each endpoint with negotiated telemetry reports its own preferred path, reason, direct bytes sent and bytes directed to the server path, counted before queue admission. The report freshness threshold starts at 30 seconds and grows with the sender's active grant count. Client-reported counters are separate from server traffic totals and quotas. [Direct peer configuration and diagnostics](DIRECT-PEER.md). **Direct connection encryption** sets the profile's TCP/UDP cipher policy. A worker restart applies the new choice. **Status** displays configured and active profile policies. Actual ciphers are shown from fresh reports for each connection. During an account policy change or profile disable, the panel shows revocation pending until acknowledgment or grant expiry. It also shows pending revocation after a session ends when the remaining peer still needs to acknowledge.

**Announced external address** combines the client IP visible to the VPN server
with the port announced for direct connections. **UDP address seen by server**
shows the latest UDP source tuple confirmed by the server observer for the grant,
when available. NAT can use a different mapping towards another peer.

**Direct path since** shows when the worker first received a direct UDP or TCP
report for that direction in the current reporting interval. Grant renewals and
switches between direct UDP and TCP preserve the time. A report of server
forwarding, a gap beyond the freshness window or a new grant starts a new
interval on the next direct report. The panel displays the time in the browser's
time zone. Pair results are paged in groups of 24. Use the search, path filter
and page controls above the list.

**Pause a pair.** Select the profile and both accounts, then enter 1–1,440 minutes. The worker immediately stops issuing and renewing grants for the pair. The panel shows pending revocation until both clients acknowledge or the last grant expires (at most 30 seconds). Clients without acknowledgment support use the expiry bound. The pause survives reconnection and automatic recovery of one profile within the worker. A profile can hold up to 128 simultaneous pauses. Use **Resume pair** to remove the pause. Pauses expire on worker restart. In **Users**, enable **Disable direct peer connections** to persist a ban on direct connections for that account. The INI key is `peer_direct_disabled = true`. Normal VPN access remains available. The panel reports the saved INI value and the worker's effective policy separately, including reload delays and failures. Administrative pair actions are recorded in the server log.

### Active connection actions
In **Users**, open an online user's action menu and choose **End sessions**.
This opens the dashboard dialog. Choose a profile if several are active.
The panel checks sessions and reconnect support again before submitting.
**Disable account** is separate: it ends all sessions and blocks even manual
sign-in until an administrator enables the account again.

Both entry points check every session for that account and profile, including
other pages. The dialog warns if only some clients support reconnect control.
If sessions or capabilities change at confirmation, reopen the dialog to
review the current selection.

Each row of the live-client table carries two operations; both go to the data plane over
the control socket and take effect immediately.

- **End session** — click the cross on an incoming connection. Both modes end
  all of this user's sessions on the selected profile, including sessions on
  other devices. The account stays active.
  - **End session** (default) allows the client to retry if automatic reconnection
    is enabled, retries remain and access is still permitted.
  - **Disconnect without automatic reconnect** stops automatic retries on
    compatible clients. Start the connection manually to reconnect. This does
    not block future sign-ins.

  The dialog resets its choice each time it opens. The panel warns when the
  server or client cannot offer a choice. Older clients may reconnect in either
  mode. Success confirms that the server ended the sessions, not that every
  device received the command.

  For `POST /api/clients/{username}/kick` and `POST /api/v1/clients/{username}/kick`,
  send `{"profile":"main","reconnect_allowed":true}` to allow retries. Passing
  `false` or omitting the field preserves the original API behavior. Omit
  `profile` to target all profiles. The clients list reports
  `kick_reconnect_supported` per session. Older workers omit this field.

- **Set bandwidth** (`POST /api/clients/{username}/bandwidth`) — an individual
  account limit in Mbps. The dialog displays the effective session limit separately
  and reads the saved individual override; an inherited group limit is not
  silently converted into an individual override. Only an explicit `0` clears
  the override and inherits the group limit (or unlimited when none is set).
  The same cap is applied **independently and concurrently** to
  upload and download: for example, `50` means up to 50 Mbps in each direction (up to
  100 Mbps aggregate at full duplex). All multipath streams of a session share their
  direction's allowance; TCP and UDP behave the same. The value is saved to the
  users file and applied to all live sessions of that account across profiles.
  The optional profile identifies the originating profile, not the scope of the
  change. Blank, fractional, negative and oversized values are rejected. The panel
  checks the user revision before writing. If the result is unconfirmed, reload
  current settings before retrying.

### Backup / Restore
The **Backup** and **Restore** buttons are in **Settings → Backups** at the
bottom of the sidebar. Backup preparation is
shown in the panel, download errors stay on the dashboard, and a second backup
request is not dispatched while the first is running.

- **Backup** (`GET /api/backup`) — the browser downloads
  `qeli-backup-<unixtime>.tar.gz`: a portable archive of managed files under **`/etc/qeli`** —
  the server config, the users file, the **per-profile identity keys**,
  `usage.json`, `notify.ini`, the client profiles and the panel's TLS cert. Leftovers
  from earlier restores (`.pre-restore-*`, `.restore-*`) are
  excluded so an archive can't nest inside the next one; local editor rollback history
  (`.config-history`) is excluded as well, so superseded credentials do not accumulate in
  portable backups. The file lands **off the box**,
  on your machine. If any critical file (identity, `server.conf`, the users database)
  turned out to be unreadable, the download is **refused** with an
  explanation rather than handing you an archive that only looks complete.
  If the archive passes mandatory validation but tar reports warnings, the
  panel indicates that some optional files may be missing. Details are written
  to the server log; review the archive contents before relying on it.
  The active config, users database, existing identity keys and enabled HTTPS panel
  TLS files need absolute paths within `/etc/qeli`. Take a manual backup when critical
  files live elsewhere. A disabled profile with no identity key on disk can be backed up and restored
  without one. A server with users or groups only in
  the main INI and no external database gets an empty users file in the archive.
  The live tree is untouched during download, and the empty file keeps the same
  effective user list after restore. An existing database is included in full.

  The portable archive omits top-level files and subtrees used by retained or live
  routing hooks. Back up these dependencies separately. To restore on a different
  machine, install the hooks and their dependencies locally before using the panel
  archive. If a protected subtree also contains a required managed file, the panel
  declines the download and asks for a manual backup. Both download and upload
  enforce 16 MiB compressed, 64 MiB expanded and 5,000 tar entries.
  > **The archive holds secrets.** Private identity keys, argon2 password hashes, the
  > reversibly-encrypted `password_enc` values and client profiles with a plaintext
  > password in them. Treat it as key material — encrypted storage, not a shared drive and
  > not a repository.
  >
  > **What the archive does NOT contain: the key that decrypts `password_enc`.**
  > `/var/lib/qeli/panel-secret.key` deliberately lives outside `/etc/qeli`, so an
  > unencrypted panel archive never carries both ciphertext and its key.
  > After restoring only a panel archive onto another machine, the Argon2 hashes still
  > authenticate users, but the old passwords cannot be decrypted and re-issued in a
  > `qeli://` link/QR; reset the password to do that. A complete manual disaster-recovery
  > backup must also preserve `/var/lib/qeli`, and the resulting archive must be protected
  > as containing the decryption key. On upgrade the legacy
  > `/etc/qeli/panel-secret.key` is migrated automatically.
  >
  > **The panel's session-signing key is not in the ordinary archive either.** It is a
  > separate file, easy to confuse with `panel-secret.key` because both are "panel keys".
  > The session key lives at `$STATE_DIRECTORY/session.key` — under systemd that is
  > `/var/lib/qeli/session.key`, outside the `/etc/qeli` tree the archive captures; the
  > fallback without `StateDirectory` is `/etc/qeli/.session_key`, and only then is it
  > included. In practice: after restoring onto a different machine, every panel login has
  > to be done again. Not data loss, but not something to discover mid-incident either.
- **Restore** (`POST /api/restore`) — choose a `.tar.gz` and then a restore mode.
  **Restore as overlay** replaces files carried by the archive and keeps other
  files on disk. **Restore exactly** also removes files absent from the archive,
  including nested files such as outgoing client profiles. Both modes replace
  the entire archived users database. Accounts created after the backup can be
  lost in either mode. Exact restore preserves hidden operational entries,
  writer lock files and routing hook dependencies. Cancel, Escape, the close
  button and clicking outside the dialog cancel the restore. The panel uploads
  the file for a read-only listing before confirmation. The archive accepts
  regular files and directories under `qeli/` and one optional top-level
  `statistics.sqlite3` file.
  A path component consisting of `..` is forbidden. Names such as
  `site..east.conf` are supported.
- Before publishing anything the server snapshots the
  current state to `/etc/qeli/.pre-restore-<tag>.tgz` (`0600`, the newest 5 are kept). If
  the snapshot can't be taken the restore is **refused**. The snapshot is intended
  for manual recovery of the previous tree: extracting it over the live directory
  does not remove files introduced after it and is not an exact rollback.
  Review the snapshot and current files before restarting. The panel rejects
  archives larger than 16 MiB before reading them into memory. After publication,
  it shows the snapshot path and required restart. Unconfirmed or partial results
  remain visible on every panel page in the current browser tab. Panel restart
  actions are blocked until the operator explicitly acknowledges the result on
  the dashboard after verification; never automatically repeat a restore.
  A successful saved restore can still be applied with a restart.
- Extraction goes into a staging directory, never straight into `/etc/qeli`: the content
  is vetted again (no executable files; `post_up`/`post_down` and `password_command`
  **cannot be introduced or changed** by a restore — the same rule the config editor
  enforces; a restored server config must pass the same profile validation the worker
  runs at startup). Only then are the files moved across with atomic renames.
- Two restores never run at once — the second is refused with "another restore is already
  in progress". After a successful restore you **must restart** to apply it, and a
  *Config restored* notification fires.
- Panel saves, `qeli set-web-password`, and restore share a server-INI sidecar
  lock. Exact restore preserves `.lock` files, and old archived lock files are
  not published over active ones. A manual SSH editor does not take this lock:
  do not edit the INI concurrently with a panel or CLI save.

Each enabled profile in the restored INI requires its identity key. A disabled
profile can be restored without a key when the archive has none. Included managed keys must be
regular 32-byte files, including in overlay mode. Enabled HTTPS
requires a complete readable matching PEM pair; managed paths are checked in
staging, external paths against existing server files. Missing or corrupt
dependencies are rejected before publication. Archive UID/GID values are ignored:
extraction creates files as the server user. Nested `.lock` files retain their
inodes and do not prevent `exact` restore.

Backup/Restore preparation shares 60 seconds across config-lock admission, all tar
commands and preflight. Portable gzip is limited to 16 MiB compressed, 64 MiB expanded
and 5,000 entries. The separate pre-restore gzip is limited to 64 MiB compressed.
Exceeding the size or time limit stops the operation before publication. An unreadable file makes the rollback
snapshot fail and prevents publication. Once publication starts, filesystem operations
finish under the lock; no hard filesystem I/O deadline is promised. Cancelling a request
does not cancel a running restore. A duplicate restore immediately receives HTTP 409,
including while the first awaits the config lock. [Troubleshooting](TROUBLESHOOTING.md#659-backuprestore-timeout-archive-limit-and-incomplete-snapshot).


#### Statistics in backups

Backups exclude statistics by default. When the database exists, even if
recording is disabled, **Settings → Backups → Include statistics database**
(`GET /api/backup?statistics=1`) adds a consistent SQLite snapshot including
committed WAL data. A missing database or an archive over the size limits
causes the requested download to fail. Back up large databases separately.

Wait for settings to load or retry after an error. Save or discard pending
statistics changes before restoring. Enabling recording updates database
availability immediately without opting into backup.

The panel first uses `POST /api/restore?inspect=1` to list the archive without
changing configuration or history. If the file contains a snapshot, the
confirmation offers a separate, unchecked **Restore statistics too** option.
Leaving it unchecked preserves history even for exact restores. Selecting it
(`statistics=1`, optionally with `exact=1`) replaces metrics, user history
and completed sessions rather than merging them. The server checks format,
integrity and the storage limit before publication. A missing or corrupt
snapshot is rejected. When restoring history, the manual rollback archive
also includes the previous database if present. Local recording, retention
and timezone settings are preserved. Recording stays off on a fresh server.
Statistics do not replace accounting or quotas. With history selected, the server checks
the SQLite destination for write access and room for the snapshot plus 64 MiB
before publication and again at import. On `publication_started=true` check
the files and `rollback_snapshot`; a late failure is still possible.

#### Manual SQLite backup

The default path is `/var/lib/qeli/statistics.sqlite3`. Use the absolute path
from `QELI_STATISTICS_FILE` if configured. Panel backups and restores require
the database to live outside `/etc/qeli`. For a live server use
[SQLite .backup](https://sqlite.org/cli.html), not `cp` of the main file alone:
recent transactions may still be in the [WAL](https://sqlite.org/wal.html).
The snapshot contains usernames and connection history. Run this with read
access to the database in a protected directory with `sqlite3` and `mktemp`:

```sh
set -eu
umask 077
db=/var/lib/qeli/statistics.sqlite3
test -f "$db"
backup_dir=$(mktemp -d)
sqlite3 -readonly "$db" ".backup '$backup_dir/statistics.sqlite3'"
test "$(sqlite3 -readonly "$backup_dir/statistics.sqlite3" 'PRAGMA integrity_check;')" = ok
printf '%s\n' "$backup_dir/statistics.sqlite3"
```

Move the verified snapshot to secure off-server storage. To restore manually,
stop Qeli and every process using the database. Move the old database and its
optional `-wal` and `-shm` files together to a separate directory. Install the
verified snapshot at the configured path with the service owner and mode
`0600`. Do not reuse the previous WAL or SHM. Start Qeli and review settings
and reports. Unlike panel restore, replacing the whole file manually also
restores settings from the snapshot.

### Failure during archive restoration

Restore publishes files through individual atomic renames; the whole tree is not
one atomic transaction. A rename or exact-cleanup failure returns HTTP 500 with
`ok: false`, `publication_started: true`, and `rollback_snapshot` naming the private
snapshot. Some files may already have changed. Inspect the tree and recover from
that snapshot before restarting. A process crash disconnects HTTP; locate the
latest created `/etc/qeli/.pre-restore-*.tgz`, inspect it and recover the old tree.

`tar xzf <snapshot> -C /etc` restores snapshot members but does not remove new files
introduced by a failed restore. For a complete recovery, compare the tree with
the snapshot and remove only confirmed newly introduced files. Preserve the
snapshot and active `.lock` files; coordinate recovery with other writers. Check
config, users, identity and TLS before restarting. Automatic rollback and power-loss
guarantees are not provided.

The snapshot is created after staging validation and acquisition of FileLocks for
the active config and managed users/identity paths from both old and new configs.
Each additional lock waits up to 5 seconds within the shared preparation budget.
A busy lock returns HTTP 409 before publication. Invalid archives do not rotate
previous snapshots. Successful restores retain the five newest by mtime and always
preserve the current recovery snapshot. Publication failures do not rotate snapshots.

Uploaded archives cannot contain `.config-history`, `.pre-restore-*`,
`.restore-upload-*` or `.restore-staging-*` at any level: these are local operational
state. A full pre-restore snapshot is for manual recovery, not API upload. File-only
command checks cover both `.ini` and legacy `.conf`; notify.ini uses its own parser.
Exact retains nested `.lock` files even in a directory absent from the archive,
while removing that directory's ordinary files.

`exact` accepts `true/1/yes/on` and `false/0/no/off`, case-insensitively, trimming
surrounding spaces. An absent parameter means overlay. Empty or unknown values
return HTTP 400 before restore starts.


Filesystem failures opening/checking locks and tar extraction failures return
HTTP 500; actual external FileLock contention timeout returns HTTP 409. Structurally
invalid uploads still return HTTP 400. Pre-publication failure reports
`publication_started: false` and `rollback_snapshot: null`.
The panel displays the reason for such an explicit refusal. If the response is
lost or incomplete, check the current state before retrying.
If storage becomes read-only after extraction, staging cannot be removed either:
a private `.restore-staging-*` directory remains with modes 0700/0600. Once storage
is writable and restore has finished, inspect and remove that temporary directory.
Subsequent restores do not use it; portable backups and rollback snapshots exclude
operational staging/upload paths.

Fresh restoration with mixed inline/external users requires the external users INI
in the archive even when inline accounts exist. The external file wins duplicate
user/group names; group references are validated on the union. Restart applies
the restored credentials and restrictions. `/var/lib/qeli/panel-secret.key` remains
machine-local state excluded from portable archives. On the same server the preserved
key allows reissuing the old link. On a new server without that key, old password_hash
values still authenticate, but reissuing password_enc needs recovery of a separate
state backup or an explicitly authorized password reset. Decryption failure itself
does not change passwords.

### Quick start page
Its own sidebar page: a table of ten masking modes, each launchable with **Launch** —
`reality-tls` (TCP 443, badged "flagship"), `reality` (8443), `fake-tls` (8444),
`obfs-ws` (8445), `obfs-none` (8446), `plain` (8447), `udp-fake-tls` (UDP 8448),
`udp-quic` (8449), `udp-obfs` (8450), `obfs-awg` (TCP 8451). Each row shows the
transport, the port and one line on what the mode does.

What **Launch** does:
1. reads the current config and **checks the port**: if that port+transport is already
   taken by a DIFFERENT profile you get a "Port already in use" popup with a link to
   Config (re-launching the SAME mode is allowed);
2. asks for confirmation and the IP mode **inside** the tunnel: `auto`, `ipv4`, `dual`, or
   `ipv6`. The first launch builds from canonical defaults (`/api/config/defaults`) and
   assigns `0.0.0.0:<port>`, its own `vpn<N>` TUN, collision-free addressing, DNS/NAT,
   and the selected obfuscation stack.
   - `auto` chooses `dual` only when a public GUA is observed on an IPv6 default-route
     interface and `ip6tables` is available; otherwise it stores a fully usable `ipv4`;
   - explicit `dual`/`ipv6` refuses to launch without those prerequisites or with MTU <1280;
   - IPv6 receives a unique RFC4193 `/64`, the `::1` gateway, an IPv6 DNS listener and
     NAT66; `dual` retains NAT44 while `ipv6` disables IPv4 NAT/forwarding;
   - `auto` resolves once. Re-launching an existing profile preserves its concrete IP mode,
     credentials and manual settings. Explicitly choosing another mode intentionally
     switches and normalizes the complete egress contract without rotating credentials.
   Existing client links therefore keep working; use explicit Config actions for rotation
   or reset;
3. sends the expected config revision to `POST /api/config/quickstart/{mode}`. The server holds
   the config writer lock while it re-reads, builds, validates, snapshots and atomically writes
   the profile; a concurrent panel/SSH edit produces a conflict instead of being overwritten.
   Only after that successful operation does the page restart the server.

When it's done a modal shows the profile name and endpoint plus, for the modes that need
them, the newly generated (first launch) or preserved (repeat launch) **REALITY short_id**
and **obfs pre-shared key** with a Copy button — these have to go into every client. The
same modal reminds you that clients also need the
server's pinned public key (`qeli show-identity`, or Config → Global → Server identity
keys), and for the TCP modes it repeats the mobile/LTE path-MTU warning.

The modes are independent — each gets its own interface, subnet and port — so running
several at once is the recommended production layout (a client connects on whichever port
gets through its network).

The complete selection rules, routed GUA, `off/manual/route/nat66`, NDP proxy, client `ipv6=auto|required|off`, and
leak verification are documented in the [IPv6 guide](IPV6.md).

### Config

- **Top tabs** — `Global` + one per profile (+ add). A profile's settings are
  **all on one page** (no inner tabs); a **sticky jump nav** (Bind / TUN / Pool /
  Routing / DNS / DHCP / Obfuscation / Performance) is pinned under the header.
- **Profile** — an `enabled` toggle and sections with **every** field: transport/
  bind/identity path, TUN (including `ip_mode`, IPv4/IPv6 gateways, MTU and multi-queue
  `queues`), separate IPv4/IPv6 pools, exclusions and reservations, routing with NAT44 +
  `off|manual|route|nat66` + pushed routes, dual-family DNS + blocklist,
  DHCP (TAP only — see below),
  obfuscation (mode/cipher/fronting, TLS masking + SNI pool, REALITY +
  `handrolled`/`peek`, padding, heartbeat, fragmentation, the automatic Reality/H2 carrier (no user switch), traffic-norm,
  anti-fingerprint, QUIC, **multipath**), performance (limits, rate-limit/
  new-session, TCP/TUN buffers).
- **Full target probability (UDP):** entering a value manually, including 0.72,
  pins the probability. Check the option below the field and save the profile
  to restore adaptive sizing.
- **Recordizer batching:** profile → Obfuscation → PACKET_MUX recordizer.
  `timed` retains timed accumulation; `opportunistic` sends ready batches without
  waiting for future packets. Delay inputs are disabled but preserved for rollback.
  `Save to Disk` does not update the worker; applying requires new sessions and
  updated cores at both ends. Almost removing accumulation delay cost around 8–9%
  TCP upload for FakeTLS, not every profile. [Charts and limits](../reports/benchmarks/recordizer_latency_2026-10-29.md),
  [application procedure](OPERATIONS.md#recordizer-batch-mode).
- **Global** — Authentication (incl. `bind_static_to_session` H-1), Web UI (TLS,
  allowlist, public_host, admin password), Logging, **Server identity keys**
  (show each profile's pinned key + **Rotate**).
- **Direct peer connections:** in Routing, enable **Client-to-client routing**
  for the TUN profile, then **Allow direct connections between consenting peers**. For a VPN client to reach a subnet behind a gateway, or for traffic between two routed subnets, enable **Allow direct access to IPv4 subnets behind gateways** as well.
  Use **Apply & Restart**. Each client configures its own consent in its INI.
  [Direct peer guide](DIRECT-PEER.md).
- **Administrator-managed IPv6 (0.8.2):** in Config, select a profile with `tun.ip_mode = dual`
  or `ipv6`, then Routing → `IPv6 forwarding / NAT66` → `manual`.
  `Upstream IPv6 NDP proxy` offers `off`, `auto`, `required`; for an on-link prefix,
  specify the upstream Ethernet interface. Switching `route` ↔ `manual` preserves NDP;
  choosing `off` or `nat66` disables NDP and clears its interface. Prepare host firewall,
  forwarding, RA and DNS, then use `Apply & Restart`. `Save to Disk` only saves the
  configuration for the next restart. See the [manual section](IPV6.md#manual) for
  responsibilities and an INI example.
- **Saving:** `Save to Disk` (writes the config, applied on next restart) or
  `Apply & Restart` (save + restart now). `Form` / `INI` views (raw
  saves verbatim — comments preserved).
- **Safe editing:** all views share a revision of the exact INI bytes (comments included).
  A save refuses to overwrite a newer panel-tab or hand edit, and switching raw/structured,
  Reload or leaving the page warns before discarding unsaved work. Before confirmation the
  panel lists changed field paths or raw line numbers. Every changing panel write creates a
  private rollback snapshot in `/etc/qeli/.config-history` (`0700` directory, `0600` files;
  newest ten retained). Open **Settings → Recovery** from any panel page to restore a
  snapshot. The server validates it and preserves the current file first. Data-plane
  changes may require a restart. Archive import remains under Backups.
  History compares each snapshot to the current INI on disk, showing the current value
  on the left and the restored value on the right. Secrets are hidden. Expand the first
  two changes to see the rest of the preview, limited to 32 changes and 12 KiB. Restore
  replaces the entire file. Reopen history if the file or snapshot changed after review.

Save/restart network preflight runs asynchronously before acquiring the write lock.
Probes share 15 seconds; after observation, five seconds remain for config-lock admission
and candidate preparation. Busy or expired preflight asks for a retry; revision and users
are re-read under the lock. [Details](../reports/audit-0.8.2/AUDIT-Q05-PANEL-TRANSACTIONS.md).

> **`Apply & Restart` needs permission to restart the service.** It runs
> `systemctl restart <unit>`. A **root** service can do this directly; the hardened
> **non-root** `User=qeli` service needs a polkit rule. The **.deb installs it**
> (`/etc/polkit-1/rules.d/49-qeli.rules`) — nothing to do. If you installed some
> **other way** (binary drop-in, tarball), the panel detects the missing rule and
> tells you to run it once on the server:
> ```
> sudo qeli install-polkit                 # defaults: user=qeli unit=qeli.service
> sudo qeli install-polkit --unit qeli-server.service --user vpn   # custom
> ```
> The dashboard attention section checks restart authorization without
> restarting and shows the applicable command on confirmed denial. Results are
> cached for up to one minute; Check again requests a fresh check after
> installation (at most once per ten seconds per server). An inconclusive
> probe is not a denial. Settings → Diagnostics and the dashboard show why
> the check was inconclusive (missing pkcheck, process information, timeout,
> execution/I/O failure, unavailable Polkit or D-Bus, or an unexpected exit
> code) with a corresponding troubleshooting instruction. Commands for an
> inconclusive check are read-only suggestions; a permission-install command
> is offered only for confirmed denial. The panel never grants permissions
> automatically; the real restart checks again.
> Then `Apply & Restart` works. **Inside a container** systemctl is not available:
> profile/data-plane changes are applied automatically via the in-process worker
> restart; a change to the **panel socket** (`web.bind`/`port`/`tls`/`enabled`)
> needs the container recreated (`docker restart <name>`). The panel now reports the
> exact reason instead of silently doing nothing.

> **DHCP — a common confusion.** In normal **TUN** mode client IPs are assigned by
> the built-in **pool** (Pool section → CIDR/reservations), **not** DHCP. The DHCP
> server is only for **TAP/bridged** setups. With DHCP off, TUN still assigns IPs.

### Restarting the server: worker vs full restart
The panel has two different restarts and the difference matters.

- **Worker restart** (`POST /api/server/restart`) — the supervisor, and with it the panel
  itself, keep running; only the data-plane process is respawned, so the VPN profiles
  (TUN, listeners, DNS, DHCP) are torn down as the old worker exits and rebuilt by a
  fresh one. The panel never goes down — its JS just polls `/api/status` until clients
  reappear. This is what **Launch** on the Quick start page runs.
- **Full restart** (`POST /api/server/full-restart`) — `systemctl restart <unit>` (the
  unit is detected from the process's own cgroup, falling back to `qeli.service`). The
  whole process is replaced, panel socket included. This is what the **Apply & Restart**
  button on the Config page runs.

**A full restart is REQUIRED** for the fields the panel listens on: `web.enabled`,
`web.bind`, `web.port`, `web.tls`, `web.tls_cert`, `web.tls_key` (and `web.base_path`) —
they are bound when the supervisor starts and a worker restart does not reapply them. A
save that touched any of them says so: apply it with a FULL restart. A full restart
is also required after changing `auth.users_file`, `web.persist_session_key`, or the
active logging settings `logging.level`, `logging.file`, and `logging.time_format`.
Before a full restart, the panel also checks for an enabled profile, admission
for an enabled panel, and a readable certificate/key pair when TLS files exist.
If this fails, the running process stays up; correct the configuration and retry.

- **The panel session survives a full restart** as long as `web.persist_session_key` is
  on (the default: the session-signing key is kept in a `0600` file). Turn it off and
  every restart logs everyone out.
- **Permissions.** The restart is pre-flighted so it fails *loudly* rather than silently:
  no systemd (a container or a hand-run process), no `systemctl` binary, or a non-root
  service with no polkit rule at `/etc/polkit-1/rules.d/49-qeli.rules` — in that last case
  the reply tells you to run `sudo qeli install-polkit` (the `.deb` ships the rule
  already). The HTTP reply is sent first and `systemctl restart` runs ~0.8 s later, so the
  browser gets the answer before the process is replaced.
- **Inside a container** systemctl is unavailable; if the change does NOT touch the panel
  socket the panel falls back to the worker restart on its own and says so.


<!-- normative-sync: panel-editor-state-v1 -->

### Config editor operation and confirmation

Save reviews the current draft and writes it with the revision that draft was
loaded from. Repeated clicks cannot start another action while a confirmation,
write or restart is pending. Edits made after the review opens remain unsaved
if they differ from the submitted draft. Apply & Restart stops if saving is
cancelled, fails or leaves newer edits unsaved. An unconfirmed full restart
keeps the indication that panel socket changes still need a full restart.

Reload and Form/INI switching request confirmation before discarding a dirty
draft. Leaving the page uses the browser's unsaved-changes warning. Failed
reads show an error and require a successful reload before saving; they do not
make initial defaults eligible for a write. If new-profile defaults alone are
unavailable, the loaded configuration stays editable, while Add remains disabled.

Recovery offers Reload if the list fails to load. Unsaved changes allow preview
but block restoration. The panel checks both the current configuration and the
selected snapshot revisions. It reloads the open editor after recovery without
restarting the server automatically.

The shared confirmation dialog initially focuses Cancel, keeps Tab and Shift+Tab
inside the dialog, supports Escape and returns focus to the initiating control
when that control remains available. Closing a nested restore confirmation leaves
the Recovery tab open.

### Raw INI config editor

The `INI` view on the Config page (`GET`/`PUT /api/config/raw`) shows the config **file
verbatim** and writes back the submitted text — **comments and formatting are preserved**.
`Form` parses the configuration and serializes it back to INI, so hand-written comments
are lost on that save; edit a comment-heavy config in the `INI` view or directly on the
server. Both views save configuration only as INI.

> **Secrets are masked in this view (since 0.7.13).** The values of `password_hash`,
> `password_enc` and `password` are served as `<unchanged>` — the editor used to show them
> verbatim, handing the admin password hash and every user secret to whoever opened the page.
> The placeholder **can be left alone**: submitted back unchanged it means "keep what is on
> disk". To change a value, type the new one over the placeholder. The rest of the file
> (comments, ordering, spacing) is still preserved verbatim.

Raw saves are guarded exactly like structured ones: the text must parse; `logging.file`
must be inside `/var/log/qeli`; `auth.users_file` and `identity_key` inside
`/etc/qeli`; `web.tls_cert`/`tls_key` inside `/etc/qeli` or `/etc/letsencrypt`;
`web.password_hash` must be a valid argon2 hash (the hand editor is the easiest
place to lock yourself out with a typo);
`routing.post_up`/`post_down` can neither be introduced nor changed through the panel;
and the config must pass the same profile validation the server runs at startup. Panel
settings apply live when the save response reports `web_settings_applied: true`;
when false, the previous panel settings remain active. Changing `auth.users_file`
or `web.persist_session_key`,
`logging.level`, `logging.file`, or `logging.time_format` requires a full supervisor
restart through `Apply & Restart` (or `systemctl restart qeli`). Profile/bind/tun
changes also need a restart.

When writing server INI through the API (Quick Start, form, INI editor or history
restore), send `expected_revision` from the latest config GET. A missing or stale
revision rejects the write; reload the config and retry.

### Server identity: show & rotate
**Config → Global → Server identity keys** (`GET /api/identity`) lists each profile with
its bind string and its **persisted public key** (hex) — the panel equivalent of
`qeli show-identity`; the key file is created on first read if it doesn't exist yet.
The panel reads a bounded snapshot of the current INI and refuses identity listing,
rotation, and Share when an explicit `identity_key` comes from an untrusted file.
It also refuses a custom `auth.users_file` from that snapshot for user operations.

**Rotate** (`POST /api/identity/{profile}/rotate`) generates a new key for that profile.
**The running worker keeps using the OLD key until a restart**, and after the restart
**every client of that profile must be given the new `auth.server_public_key`** — the key
they pinned before will no longer match. In other words rotating means re-issuing the
config/link to all of that profile's clients, so don't do it "just in case".

The Identity list shows the saved and confirmed active public keys separately,
and indicates when a restart is required because the keys differ. If the active
key cannot be confirmed, the saved one is not presented as active. After an
unconfirmed rotation, copying and rotating are disabled until keys are read again.
Coordinate client pin updates with the explicit worker restart.

### Subnet routes

Open **Status → profile → Direct peers → Subnet routes** to prepare reciprocal
IPv4 routes for two or more gateways. In **Users**, set each gateway’s
`client_subnet` values and restrict its account to the selected profile.
Enable client-to-client routing on that profile. **Preview routes** lists the
prefixes to add for each gateway and checks conflicts with the tunnel pool
and other accounts on the profile. Existing per-user routes are preserved. If
a gateway inherits the profile's advertised routes, the preview retains them
as explicit routes in the new list. The existing limit of 256 pushed routes per account applies.

**Apply routes** saves the entire reviewed update under one users-file
lock. If the plan changed after preview, run the preview again. A reload request
is not confirmation of application; verify it before reconnecting the gateways
to receive the new pushed routes. For direct paths, enable server-side
direct subnet routing and configure both gateways using the
[Direct Peer guide](DIRECT-PEER.md#direct-routing-between-ipv4-networks-behind-linux-gateways).

### Users & groups

The **Restrictions** tab in the user editor controls VPN logins across all
permitted profiles. By default there is no schedule. Block or allow only
during up to 32 weekly periods. The start is inclusive and the end exclusive:
Friday 22:00–06:00 extends into Saturday morning. Select **All day** for a
full day. The fixed UTC offset is independent of the statistics time zone.

**Allow connections from** (`blocked_until`) sets an inclusive start, and
**Block connections from** (`allowed_until`) sets an exclusive end. Either bound
may be omitted. Add a one-time block from `pause_from` (inclusive) to `pause_until`
(exclusive) to suspend logins regardless of the weekly schedule. Normal rules
resume afterwards. These timestamps use Unix seconds. The /users response reports
`access_periods_supported: true` when the new fields are supported. Existing sessions continue
unless you opt in to disconnect them when access is blocked. The worker checks
those sessions on policy reload and approximately every 10 seconds. Quotas,
account expiry and profile permissions still apply independently.

The `access_schedule` key in `[user:name]` holds a single JSON object, e.g.
`access_schedule = {"mode":"deny","utc_offset_minutes":180,"windows":[{"days":[6,7],"start_minute":0,"end_minute":1440}]}`.
Use the same field in POST /users or PUT /users/{username}. Omission on update
preserves the policy; `null` clears it. Upgrade the server and worker before
using this feature on older deployments.

- **IP reservations.** Create the account, then open its **IP reservations** tab. Set
  an IPv4 and/or IPv6 address from each server profile's pool. An empty field uses
  dynamic assignment for that family unless a legacy account address is set.
  A `dual` profile can reserve both. **Save reservations** writes the same
  `pool.reservation.<user>` and `pool.ipv6.reservation.<user>` entries as
  **Configuration → IP address pool**, without restarting the server or saving
  other account settings. The two editors show one record per **server profile + login**,
  not two independent reservations. Add, change, or remove an address in either editor.
  If the other editor is already open, use **Reload reservations** in the user editor
  or **Reload** in Configuration to see the saved values. A stale editor cannot
  overwrite the new INI. Restart the server to apply the saved addresses.
- On the **Networks and routes** tab, allowed networks restrict access, per-user
  routes override advertised profile routes, and `iroute` points to networks
  behind the client. A tunnel-address reservation does not create or change them.
- **Create/edit:** enter the password in **plaintext** — the server hashes it
  (argon2id) and stores a reversibly-encrypted copy (for config re-issue, below).
  Fields: bandwidth limit and read-only legacy burst, group, max sessions,
  **allowed profiles** (interface isolation), allowed networks and **per-user routes**.
  Clearing the group removes the stored value. The editor preserves legacy
  account addresses. To migrate them, save matching reservations in the relevant
  profiles and restart the server to apply them. Then clear the old address through
  `PUT /api/users/{username}` with the current `expected_revision` and `null` for
  the corresponding `static_ip` or `static_ipv6` field.
- **Groups** (`/api/groups`) — named templates kept in the same users file next to the
  users (a `[group:<name>]` section) carrying three fields: `bandwidth_limit_mbps`,
  `max_sessions`, `allowed_networks`. A member inherits whichever field it does not set
  itself — **the user's own value always wins**, and when neither sets it there is no
  limit. Groups can be created, updated and deleted; the worker re-reads the users file
  after a change.
- **Actions (⋯) → Set data cap / expiry**: a lifetime **download** cap (GB, `0` =
  unlimited) and an account **expiry** — set it as *Expire in (days)* or pick a concrete
  **calendar date** (*Or until date*, the two fields stay in sync). On/after the expiry
  the user can no longer connect and any live session is dropped, and a *Quota breach*
  notification fires. **Reset usage counter** is in the same menu.
  - **The data quota counts DOWNLOAD only** (server→client). Upload does not count toward
    that quota, so a user cannot be locked out by sending. This is separate from the
    `bandwidth.limit_mbps` rate cap, which limits both directions. The usage column shows
    the two directions separately —
    `↓` download (the metered one, drawn against the cap) and `↑` upload — and the bar
    tracks download vs the cap.
- **Actions (⋯)** also enables, disables or deletes the account. Disabling ends
  active sessions.

The user list can be filtered by group, allowed profile, quota usage and
expiry. A profile filter includes accounts allowed to connect to every profile.
**Edit User** shows the timestamp of the last traffic recorded by accounting.

#### Sorting and account creation time

Click a user-column heading to select its sort order; click again to reverse it.
The same options are available in the sort selector. Selected users are retained,
and pagination returns to the first page. The Created column uses the browser's
local time zone, with UTC in the tooltip. The server stores `created_at` once
when creating an account through the panel or `add-client`. Older or manual
entries without a timestamp show Unknown time and sort after known dates in
either direction. Editing an account or rotating its password does not assign
a new creation date.

#### Pausing automatic polling

Three consecutive failed cycles of any single periodic poll pause all background
polls on the current page. The last displayed data is retained and a pause message
appears. Click Resume auto refresh in that message to retry. Returning to the tab
does not automatically resume polling. Manual actions remain available; hidden
tabs do not issue background requests.

### Usage & quotas
The **Data usage** column of the users table (`GET /api/usage`) shows the lifetime
download (↓) and upload (↑) totals on one line. The download quota, connection
count and expiry appear below. Volumes use decimal units (1 GB = 10⁹ bytes).
The quota bar appears when a cap is set. Quota, expiry and counter reset are available under **Actions (⋯)**.

- **Where it lives.** A separate sidecar file, **`/etc/qeli/usage.json`** — not the users
  file (which holds password hashes and is rewritten on every CRUD), so accounting never
  risks it. The worker writes it atomically; the panel re-reads it on every `/api/usage`
  request and marks who is currently online.
- **How it accrues.** TCP and UDP count the size of inner packets accepted into
  the server's outbound queue, including their inner IP headers. Padding,
  encryption, outer headers and management frames are excluded. The counter
  measures queue acceptance and does not attest to delivery. Direct Peer
  traffic that bypasses the server is outside the server's usage counters.
  Previously stored totals carry forward.
- **Connection count.** Each successful VPN authentication counts once, including
  a session that stays idle. Adding a bonded stream or changing the WAN path
  does not add a connection. After a successful login or traffic collection,
  the service updates the user's last-seen timestamp.
- **Download cap.** The cap applies to server-to-client bytes. Upload is recorded
  separately. A value of 0 means unlimited. Authentication checks the current
  download counters, including bytes since the last sweep.
- **Quota and expiry on active connections.** The worker checks active sessions
  every 10 seconds, independently of saving the sidecar. Before removing a
  session it checks the current limit, usage, expiry and access again. The
  worker revokes routing before attempting to deliver the final reason to
  clients. The entire notification batch shares a two-second deadline.
- **Changing limits and resetting totals.** These operations run in the worker.
  A reset clears both directions and keeps the configured cap, expiry and
  connection count. New traffic during the save counts toward the next total.
  If publication fails before the file is replaced, the previous totals remain.

### Issuing a config (Share / QR) — no password needed
The **Share/QR** button on a user. Give only the public host (pre-filled from
`web.public_host`, else the last-used one) → **Generate**. **No password entry** —
the server decrypts the stored copy and builds the `qeli://` link + QR. The
password is **not changed**.

- **Legacy users** (created before this feature — no stored copy): the panel shows
  "no stored password" and a **"Reset password & issue config"** button — it
  resets the password once (shows the new one), after which re-issue always works.
  (Reset is the only path: the old plaintext is unrecoverable.)

### Client manager (Client tab) — outbound tunnels
Its own sidebar page, where the panel acts as a **client**: this box dials OUT to OTHER
qeli servers (a client role alongside the server role — e.g. to send its own egress
through a remote server, or to link sites). It has nothing to do with the VPN clients
connecting *to* this machine.

**Adding a profile** — three buttons:
- **Import qeli:// link** — paste a
  `qeli://user:pass@host:443?mode=…&key=…&sni=…&rsid=…` string and, optionally, a profile
  name; without one it is derived from the link's label or its host. An imported profile
  is always **split-tunnel** — a link never carries the full-tunnel flag.
- **Paste INI config** — paste a whole client INI (`[qeli]` + `[logging]`); it is stored
  verbatim, so every client key is available.
- **Add manually** — a form: server `host:port`, tcp/udp protocol, wire mode (`fake-tls` /
  `reality-tls` / `obfs` / `plain`), user and password, TUN device (blank = auto), SNI,
  the **pinned server key** (hex; required for `reality-tls`), REALITY short_id, obfs key
  and fronting, AmneziaWG junk (jc/jmin/jmax), QUIC masking (UDP only), auto-connect on
  start, `route_local` and full-tunnel. The **Raw INI ↦** toggle in the same dialog gives
  the full config, and keys the form doesn't manage survive a round-trip through it.

In **Client → Edit profile → Form**, enable **Allow direct peer connections** for the outbound profile. **Keep direct connections while idle** becomes editable when direct connections are enabled. Both switches are off by default and appear on panel builds with Direct Peer support. Save the profile and reconnect the outbound client. Enable idle renewal on both clients. [Direct peer requirements](DIRECT-PEER.md).

Set the Linux client TUN queue size here through **Raw INI**:
`tun.tx_queue_len = 1000` under `[qeli]` (default `1000` packets, range `1..32767`,
no auto mode). There is no dedicated form control; the key is local, absent from
links/QR and not configured in a server profile. It requires a client containing
the development 0.8.2 change. Omit it with `dev_attach=true`, where an external
system owns the queue. Save, then Disconnect and Connect; do not reload the server.
The binary serving this panel must also support the key: an old editor can reject
the INI before starting a new client. This concerns the local panel host, not a
mandatory remote VPN-server upgrade for a standalone client.
[Full contract](CONFIG.md#client-tun-tx-queue).

Creating or importing requires an unused name; an existing client profile is never
silently replaced. The editor saves with the exact INI revision it loaded. If another
tab or a manual edit changes the file, the save is rejected: reopen the profile,
review the newer contents, and save again. INI reads use the client runtime's
256 KiB limit. Saving a connected profile writes the INI but does not change the
running client process. Use Disconnect, then Connect to apply it; the process's
internal reconnect loop does not reload the file.

**Where things live.**
- Profiles: `/etc/qeli/clients/<name>.conf`, mode `0600` (they contain the password in
  plaintext). Names are `[A-Za-z0-9._-]` only, up to 64 characters.
- The TUN device, unless you set one, is auto-assigned: the lowest free `vpnN` that is
  claimed neither by another client profile nor by an interface that already exists on the
  host (including a server profile's TUN).
- Each tunnel writes to `/var/log/qeli/client-<name>.log`. The active log rotates
  during operation at 4 MiB, with up to three archives. Download exports the active
  file. Older entries are available on the server in `.log.1` through `.log.3`.
- Structured diagnostics: beside the control socket, `client-<name>.status.json` (`0600`). It
  contains only state/retry, negotiated `NetworkPlan` and TX/RX/UDP counters — never credentials.

The row has shortcuts for diagnostics and editing. Open **…** in **Actions** to
connect, disconnect, or delete the selected profile.

**Connect / Disconnect.** Connect spawns `qeli client -c <file>` as a child of the
supervisor (inheriting its privileges, so it can bring up its TUN and routes). Disconnect
sends SIGTERM — the client restores DNS and routes and exits; if it hasn't left after 5 s
it is SIGKILLed. If network cleanup cannot be confirmed, the supervisor remembers
the failure. A repeated Disconnect or Delete reports it even after the process
has exited. For a client-owned TUN, a subsequent start that completes network
recovery and then shuts down successfully clears that failure. **Delete** checks
the INI revision before stopping the profile. It reports any auxiliary file it
could not remove after deleting the profile. The API requires the
`X-Qeli-Revision` header from the profile list. A
profile with `autostart = true` is connected when the supervisor starts. Autostart
reads only a stable client INI up to 256 KiB; a file that changes during reading
or exceeds the limit is skipped.

This does not create a separate client systemd service: the manager inside the main
Qeli starts `/etc/qeli/clients/<name>.conf`. `autostart=true` controls startup;
`reconnect=true` controls retries in the running client. Linux runs `post_up` after
successful TUN recreation on a full reconnect to restore custom routes. Hooks remain file-only: edit the file on the server, not through
panel/API saves. Autostart is not a watchdog for an exited process; use Connect to
start it again. [A → B recipe](../scenarios/CHAINED-SERVERS.md).

**The status is honest, not "is the process alive".** The list refreshes at the header interval and reads
the Rust client's structured status: **● Connected**, **◌ Connecting…**, **⚠ Error —
retrying** (the process is alive but the tunnel is looping on reconnect — e.g.
`reality-tls` with no short_id) or **○ Disconnected**. **Details** shows carrier/tunnel
addresses, MTU, DNS, effective routes, full-tunnel/kill-switch/multipath decisions and
TX/RX/UDP buffer/drop counters. The supervisor confirms **Connected** from a
fresh status for the current process. It checks freshness using the server clock.
Log lines remain available for diagnosis. Reports stay within 64 KiB. When
needed, Qeli omits some details while retaining the connection state.

The form understands INI keys in either case. A successful save returns the
revision of the written INI. Changes entered while a save is in progress remain
in the editor and use that revision on the next save.

### Panel source and visual checks
`python3 scripts/check_panel.py` is a dependency-free CI gate for shared control styling,
keyboard-operable custom switches, duplicate RU keys and missing translations in controls or
`qeliT`/`qeliTf` calls. A seeded lab can run `scripts/panel_visual_regression.py` to capture or
compare all panel pages in the 72-case RU/EN × dark/light × desktop/mobile matrix; the script is
opt-in because it needs a running authenticated panel and reviewed baselines.

> **Full-tunnel is dangerous on a server.** The "Full-tunnel (route ALL traffic)" checkbox
> reroutes ALL of this box's traffic through the remote server and can cut off this very
> panel and your SSH — which is why it is off by default and flagged with a warning.
>
> **Hooks are refused.** A panel-managed profile may not carry `post_up`/`post_down` or
> `password_command` (they run through a shell), and `password_file` must live inside
> `/etc/qeli`. If you need hooks, edit the profile file on the host.

### Logs tab

**Administrative actions** lists recent changes made through the panel and
integration API. It records the action, target when supplied, API token name
or panel administrator, time, and response result. It keeps up to 200 entries in
`$STATE_DIRECTORY/panel-actions.json` (default `/var/lib/qeli`).
Request bodies, credentials and response bodies are omitted.
The panel shows the number of journal write failures since the panel process
started. A nonzero count means the retained history may be incomplete.

Shows the **tail of the file** named by `logging.file` (`GET /api/logs`).

- If `logging.file` isn't set, the page says plainly that logs go to stderr/journald and
  suggests `journalctl -u qeli -n 200 --no-pager` — the panel cannot read the systemd
  journal itself.
- The path must resolve inside **`/var/log/qeli`**, otherwise you get "log path rejected"
  (so editing the config can't turn into reading an arbitrary file such as `/etc/shadow`).
- The server reads only the last ~4 MiB of the file and returns at most the requested
  number of lines: the selector offers **100 / 200 / 500 / 1000**, the default is 200 and
  the API's hard ceiling is 2000.
- **Filtering:** a level dropdown (All / ERROR / WARN / INFO / DEBUG) and a search box
  (case-insensitive). A search with no level selected is sent to the server and applied to
  the window it read; the level and the search then filter the already-loaded lines in the
  browser — so filtering works within that recent tail, not across the whole log archive.
- **Auto-refresh** uses the header interval and follows new entries if you were
  at the bottom. The stats bar shows the file path, "showing N / M
  lines" and per-level counts; lines are colour-coded by level.

### Blocked IPs

**Active blocks** opens first and shows the VPN and panel lists. Select **Lockout policy**
to edit either policy.
A dedicated sidebar tab. Lists source IPs **locked by brute-force protection** (repeated
wrong passwords), split into **two independent journals**: **VPN authentication** and
**Panel login**. Each entry shows the address, the failure count, and how long until it
auto-unblocks. **The tab auto-refreshes at the header interval** (background polling, no spinner flicker)
and the "until unblock" value **ticks down each second** — expired rows disappear on their
own, so an active block is visible in real time (previously the list loaded once on open and
a transient lock was easy to miss). The **Unblock** button releases one address, **Clear
all** releases every one — per journal, so releasing a panel lock never touches the VPN
journal. A lock also clears itself after that surface's timeout (`brute_force.lockout_secs`,
default 900 s).
Same from the CLI for the VPN journal: `qeli list-blocked` / `qeli unblock <ip>` (see
GETTING-STARTED §10).

**Lockout policy — two independent policies, edited live on this tab.** Since 0.7.7 the
*Lockout policy* editor carries **two** side-by-side policies:
- **VPN authentication** → `[auth] brute_force`,
- **Panel login** → `[web] brute_force`.

Each has its own **on/off switch**, *Max attempts*, *Window* and *Lockout*, so the tunnel
and the panel are limited (or disabled) separately. **Save policy** validates the complete
resulting INI before writing it and applies the panel policy through a live settings reload; it requests a VPN
worker SIGHUP without dropping sessions. Applying changed thresholds resets that surface's
failure counters. If the worker is unavailable, the tab reports that the saved VPN policy
will apply at its next start. If the panel reload fails, the INI remains saved while the active policy stays unchanged; the tab flags the saved/live mismatch and asks the operator to check the INI and logs before restarting. A failed INI read is shown as an error rather than defaults.
Turn a
switch off to disable rate-limiting for that surface entirely (only safe for panel login on
a trusted / loopback bind). The same policies are also editable in **Config → Authentication**
(VPN) and **Config → Web UI** (panel).

> Frequent `New TCP connection from …` from one IP on `reality-tls` in the logs are
> **scanners/probes**, not password guessing: they're transparently bridged to the
> upstream and carry no user. Real attempts show as `AUTH FAIL … user=X — wrong password`.

### Notifications

**Delivery history** is a full-width table below the notification settings.
It shows the date and time in the browser's time zone, channel, recipient,
event and result for automatic and test deliveries. Filter by channel or see
both together. The worker and supervisor each hold 20 outcomes per channel in
memory. Telegram displays the chat ID or public handle. Webhook displays the
host and any non-default port. Credentials, URL paths and queries are excluded.
The optional worker availability alerts work with the web panel disabled. They
report 30 seconds without a response and subsequent recovery. The panel keeps
the supervisor's history available if the worker has not returned its history
within two seconds.

Open **Notifications** and choose **Telegram** or **Webhook**. Set a destination,
select the events and turn on **Automatic notifications** for the relevant
channel. The server name in **Shared settings** applies to both channels.
**Send test** uses the current fields for the selected channel, including unsaved
values. You can run a test with automatic notifications off. The result appears
next to the button and refreshes the delivery history. If a history read is
already in progress, the panel reads it again when that request completes.
**Save changes** applies the settings of both channels.

Under **Server log rules**, add rules for the selected channel. Choose an exact
level (`ERROR`, `WARN`, `INFO`, `DEBUG` or `TRACE`) or **Any level**.
Leave the regular expression empty to forward every message of that level.
For example, `(?i)timeout|reconnect` matches either word regardless of case.
Rules match the first 8 KiB of the message body, and each record is sent at most once per
channel even if several rules match. The log level set for Qeli still applies.
Rules forward new server log records from the supervisor and VPN worker as they
are written. Each delivered message includes up to 2 KiB of log text. Notification
delivery logs are excluded to avoid repeated alerts.

You can add rules up to the existing 64 KiB size limit of `notify.ini`.
An invalid expression prevents saving. If you enter one in the settings file
manually, Qeli pauses log forwarding for the affected channel until you fix it.
Ordinary notifications use a separate delivery queue and continue to work.
The history labels these notifications **Log entry**. **Dropped log messages**
counts records skipped before filtering when the queue fills or when their rules
or destination changed while they were waiting.

For manual setup add one repeatable `log_filter = level:pattern` line per rule
under `[telegram]` or `[webhook]`. For example, `log_filter = error:` forwards
all errors and `log_filter = "warn:(?i)timeout|reconnect"` filters warnings.
Webhook receives `event: "log_entry"` with `level` and `target` in addition
to the usual fields.

Settings live in `/etc/qeli/notify.ini`. Both channels are off by default. Delivery is
best-effort and does not block the VPN data plane. Outbound TLS certificates are verified.

The file uses the shared INI parser with `[notify]`, `[telegram]`, and `[webhook]`
sections. Event keys belong to their channel section; unknown keys, duplicates and
invalid booleans are rejected. Example:

```ini
[notify]
server_name = edge-eu

[telegram]
enabled = false
token = ""
chat_id = ""
on_server_start = true
on_quota_breach = true
on_access_revoked = false
on_login_lockout = true
on_auth_lockout = true
on_restore = true
on_client_connect = false
on_client_disconnect = false

[webhook]
enabled = false
url = ""
on_restore = true
```

Notification settings are read only from INI (up to 64 KiB); an oversized or
invalid file is rejected without falling back to defaults. If an old
`notify.json` remains without `notify.ini`, loading fails: transfer its
settings to INI and remove the old file. Panel backups omit `notify.json`,
and archive restore rejects it. JSON remains only in the internal API and
webhook messages.

On save, the panel checks a revision of the exact notify.ini bytes. If another
tab or a manual editor has changed the file, the write is rejected; reload
the page and review the new values before saving again.

- **Server name** — a label prefixed to every message (`[name] …`) and put in the
  webhook JSON `server` field, so several servers reporting into one chat / hook are
  distinguishable. Empty = no prefix.
- **Events** (each toggled per channel): *Server start / restart*, *Quota breach* (a
  user hit their data cap or their expiry), *Panel login lockout* (an IP locked after
  too many failed **panel** logins), **VPN auth IP lockout** (an IP locked by
  brute-force protection after repeated wrong **VPN** login/password), *Config
  restored*. **VPN access revoked** (`on_access_revoked`, off by default) reports
  an active session removed when its account loses access to the profile.
  Webhooks receive `access_revoked` for that event. `quota_breach` covers the
  traffic limit and expiry. Revocation alerts are coalesced for ten seconds per
  account and profile. Quota/VPN-auth alerts have a one-hour per-key cooldown.
  Panel lockouts use ten minutes, and connect/disconnect alerts use ten seconds
  per user and event type. Before reverting to older software that does not
  recognize `on_access_revoked`, remove that key from both channel sections if present.
- The panel displays a masked Telegram token after saving. Leaving the field
  blank keeps the token while the channel is enabled. Saving the channel in the
  disabled state removes the token.

Delivery limits apply separately to worker and supervisor: **128 accepted requests
including active ones**, **8 active sends**, shared by Telegram, webhook and **Send test**.
An event sent to both channels uses two slots. A full queue drops new automatic sends;
`notify: queue full` reports the cumulative rejection count at exponentially spaced
intervals. A panel probe gets an explicit error instead. Its **10-second total timeout
includes queue wait**; timeout or handler cancellation cancels unsent work. Each automatic
HTTP send also has a ten-second timeout after admission to the active group.
Qeli tries up to four validated public addresses when TCP connection fails, with
two seconds per attempt within the same send deadline. When both IP families are
available, the second attempt uses the other family. A POST uses one connection.

Event details and the displayed server name are clipped at UTF-8 boundaries to 2048 and
256 bytes respectively. Webhook bodies are capped at 32 KiB. URL/token/chat id longer
than 4096/512/128 bytes are rejected, not shortened; saved configuration is unchanged.
Graceful stop closes admission, drains for at most ten seconds, then cancels and joins
remaining deliveries. There is no durable retry; full queues, shutdown or network errors
can lose notifications. The grace starts at the first worker/supervisor stop request;
the queue drains concurrently with cleanup and does not add ten seconds afterwards.
HTTP responses outside 2xx are logged with the channel name.

<!-- normative-sync: notify-delivery-trust-v1 -->

On Unix the sidecar must be a regular file owned by root or the running user,
without group/other write permission. Symlinks are refused; `0600` is recommended.
An untrusted file disables automatic channels and produces a panel error. A panel
save never repairs its permissions or authorizes its contents: repair the file as
an administrator, then reload it. Successful saves invalidate the process cache;
the next event loads the current stable INI snapshot, including a later manual edit.

Webhook URLs preserve query parameters and omit fragments (`#...`) from requests.
Encode spaces in the URL. Delivery accepts only HTTP/1.0 or HTTP/1.1 final status
lines of at most 4 KiB; interim 1xx responses are unsupported. Only 2xx is success.
3xx is a failure and redirects are not followed. Malformed remote response text
is never copied into panel errors or the journal.

Destinations must pass the conservative public-address policy before connection,
each candidate is checked before use; only a validated address is selected and pinned.
Loopback, private/link-local, documentation, benchmark and reserved destinations,
IPv6 translation/tunnelling prefixes and special protocol assignments are refused.
This also excludes some globally reachable special-purpose addresses; it is not an
exact IANA reachability classifier. Internal webhooks and NAT64 destinations are
unsupported. HTTPS verifies certificates and names against the bundled root store.

### Update banner (opt-in)
When `[web] update_check = true`, the panel shows a dismissible **"Update available"**
banner if a newer qeli release exists on GitHub. The check runs in the **operator's
browser** (like the marketing site) — not the server process — so there is no
server-side beacon; the browser only fetches release metadata. For `.deb` and Docker
deployments, the banner and `qeli version --check` show the command for the
[server updater](OPERATIONS.md#3-upgrades-and-rollback). Run it from the updater directory
on the Linux host. The updater chooses the host architecture, verifies the package's
checksum, or recreates the original Compose service and checks its running image.
For a locally built image, follow the [Docker build and update instructions](../../../release/docker/README.md).
Default OFF. (Desktop/mobile clients have their own opt-in check in Settings; the CLI
has `qeli version --check`.) See "Update check" in [CONFIG.md](CONFIG.md).

---

## 3. Password storage (model & trade-off)

Authentication uses the **argon2id hash** (irreversible). To allow **re-issuing**
a config for an existing user without knowing the password, a **reversibly-
encrypted** copy of the password is also kept:

- Cipher: ChaCha20-Poly1305, panel key `/var/lib/qeli/panel-secret.key` (`0600`,
  auto-generated). Stored as `password_enc` (base64) in the users file; **never
  returned over the API**. The key is deliberately excluded from the panel-generated
  `/etc/qeli` backup; the legacy `/etc/qeli/panel-secret.key` is migrated automatically
  on upgrade.
- **Trade-off (deliberate):** a server compromise (key + users file) can recover
  these passwords. They're VPN-only credentials; this is how most VPN panels work.
  For a hash-only model with no re-issue, don't set passwords via the panel/CLI
  (Share will then require a reset for each user).

---

## 4. `[web]` cheat-sheet

| Key | Purpose |
|---|---|
| `enabled` | enable the panel |
| `bind` / `port` | address and port (public IP, or `127.0.0.1` for an SSH tunnel) |
| `username` / `password_hash` | admin login and argon2id hash (hash **required on every bind, loopback included** — empty = fail-closed, the panel does not start) |
| `tls` | native HTTPS (rustls) |
| `tls_cert` / `tls_key` | your PEM cert/key; empty = auto self-signed |
| `allowed_ips` | source-IP/CIDR allowlist. Omitted, empty, or `""` = any source. Duplicate lines are folded into one list; a blocked source gets a bare 403 on every route |
| `public_host` | default host for share links (overridable in the dialog); also an allowed CSRF origin |
| `allowed_origins` | extra browser origins (host or `host:port`) accepted for mutating requests — needed for LAN-IP / domain / reverse-proxy access, else login & saves `403` |
| `base_path` | serve the panel under a reverse-proxy sub-path (e.g. `/qeli`); empty = root. See "Reverse-proxy sub-path" in CONFIG.md |
| `csrf` | CSRF same-origin protection (default `true`); `false` disables it — only on a loopback-only bind, else any website you open could drive the panel |
| `update_check` | opt-in "update available" banner (default `false`); the panel checks GitHub in the operator's browser and shows a copy-paste update command. See "Update check" in CONFIG.md |
| `session_ttl_secs` | panel session lifetime (cookie Max-Age + token expiry; default `86400`) |
| `trusted_proxies` | source IP/CIDR of reverse proxies whose `X-Forwarded-For` to trust (for the allow-list and rate-limiting); empty = XFF not trusted |
| `secure_cookie` | `Secure` on the cookie (auto under `tls`; manual behind a TLS proxy) |

All the `[web]` keys above (including `base_path`, `csrf`, `session_ttl_secs`,
`trusted_proxies`, `update_check`) are editable directly in **Config → Web UI** — they
previously required hand-editing the INI.

Server identity, key pinning, H-1, per-profile authorization, limits, wire
modes/REALITY — see [CONFIG.md](CONFIG.md).

<!-- normative-sync: server-config-writers-v1 -->
<a id="server-config-writers-v1"></a>

### External server INI writers and revision boundaries

The form, INI editor, Quick Start, history, writing CLI commands and Backup/Restore
share one sidecar lock `<canonical config path>.lock`. It protects the complete
read, validation and atomic publication transaction. Never delete or replace a live
process's lock file; exact restore preserves its inode.

An external script or editor must hold an exclusive `flock` on that same canonical
sidecar from reading through completion of writing/rename. If the editor cannot
follow this protocol, stop Qeli and finish concurrent panel/CLI operations first,
edit the INI, run `qeli check-config`, then start the service. `expected_revision`
detects changes to the previously read file; a second read also detects changes
during save preparation. This detects conflicts rather than blocking arbitrary
root writers: a write without the sidecar lock between the final check and rename
is not protected.

Saving a profile does not change active bind/TUN/DNS parameters. Apply it through
an explicit worker restart; startup-only panel fields require a full process
restart. An invalid restart candidate is refused before stopping the active worker.
History applies eligible web fields live; archive restoration requires an explicit
restart. These boundaries are checked by the shared
[runtime scenario](../../../scripts/audit_panel_config_lifecycle.py) and recorded
in the [D07 register](../plans/AUDIT-DEBT.md).

## Integration API and token scopes

See the [HTTP API reference](API.md) for all methods, limits, and request and response examples.

Open **API → API tokens → Create token** and choose the scope and lifetime.

- **Monitoring only** permits `GET /api/v1/ready`, `GET /api/v1/system` and `GET /api/v1/metrics`.
- **VPN operator** adds access to VPN accounts, live sessions, quotas and traffic counters, with read access to group templates.
- **Administrator** permits all versioned methods, including configuration and backups. Existing tokens issued with administrator access keep their permissions.

Select **Until a date** for a token valid through the end of that day in the
browser's time zone, or select **No expiry**. The form initially selects a date
90 days ahead. At expiry the server rejects the token. Rotation preserves scope
and expiry. Successful access updates the last-use timestamp at most once per minute.
Qeli displays the secret when issuing or rotating the token. Copy it then.
Use **API → Methods** to search and copy a request and view its minimum token
scope. Request examples use time limits without automatically retrying writes.
The configuration example skips the worker restart when the server confirms
that it is not required. If token issuance or rotation is unconfirmed, check
the list and integration before retrying; the generated token cannot be recovered.

If you roll back to an older token verifier, newly issued scoped or expiring
tokens are rejected. A permanent administrator token remains compatible.
After returning to 0.8.6, the server again checks scope and expiry against the
saved record.

The local CLI shares the panel's token store. Run it as the Qeli service user
(`qeli` for the default Debian installation, or the container user in Docker).
Omitting the name in create, rotate or revoke selects `admin`.

```bash
sudo -u qeli qeli api-token create automation
sudo -u qeli qeli api-token list
sudo -u qeli qeli api-token rotate automation
sudo -u qeli qeli api-token revoke automation
```

The store lives in `$STATE_DIRECTORY/api-tokens.json`, defaulting to
`/var/lib/qeli/api-tokens.json`. Use the same state directory for the service and
the CLI. Persist `/var/lib/qeli` in Docker to keep tokens across container replacement.

Use the panel URL, including its configured `base_path`, with `/api/v1` appended.
Authenticate with `Authorization: Bearer <token>` over HTTPS or through the panel's
loopback SSH tunnel. The panel IP allowlist also applies to the integration API.
`GET /api/v1/methods` provides the catalog as JSON. The API uses the panel's 16 MiB request-body limit. Client commands accept an
optional string `profile`. Omitting it targets all profiles for that user. The v1
bandwidth command requires an explicit `mbps` and saves the cap for the entire account.
The `profile` filter only narrows immediate application to live sessions. Use `0` to
clear the per-account cap. For configuration writes, read
the current `revision` first, submit it as `expected_revision`, and explicitly apply
the saved settings when ready. Check the HTTP status and the `ok` field when the response includes it. System and metrics return data directly.

```bash
printf 'Authorization: Bearer %s\n' "$QELI_API_TOKEN" |
  curl --header @- https://vpn.example.com/qeli/api/v1/status
```

## API authentication and attempt limits

<!-- normative-sync: panel-web-auth-v1 -->

Panel pages use the `qeli_session` cookie. HTTP Basic is supported for `/api/*`;
its scheme is case-insensitive (`Basic`, `basic`, `bAsIc`). The username is compared
exactly; password spaces and colons are preserved. Service JSON API payloads do not
change INI as the sole configuration-file format.

`[web] brute_force.*` governs admin login and API Basic independently of the VPN
policy under `[auth] brute_force.*`. Hard lockout applies to the client IP; behind
a configured trusted proxy the validated X-Forwarded-For chain supplies that IP.
Ordinary probes without credentials or with an invalid/expired cookie do not count
as password attempts. The admin username never receives a global hard lockout.

Password verification shares an Argon2 semaphore (2–8 jobs based on available
CPU count). After queueing, the IP is checked again: a locked source receives 429
before hashing. Already admitted jobs may complete; their results are recorded
before permit return even when the HTTP client cancels its request.

CSRF applies to mutating API requests, including login and Basic. Origin takes
precedence over Referer; allowed host/port are compared. CLI calls without either
header are supported. `trusted_proxies` also controls trust in forwarded HTTPS
and prefixes; a direct caller cannot impersonate a proxy.

Logout revokes all previously issued admin sessions through persistent session
generation and clears the browser cookie. Persistence failure returns an explicit
500: browser cookie removal does not prove successful token revocation. With
healthy persistent key/generation files, revocation survives restart. An authenticated
login page redirects directly to the canonical panel root. Web-panel TOTP is not
implemented; VPN TOTP is a separate mechanism.

### Save failures and restart confirmation

<!-- normative-sync: panel-transaction-outcomes-v1 -->

Form/INI/Quick Start/history require a fresh `expected_revision`. Save publishes a
private rollback snapshot before replacing INI; it does not restart the worker.
An error containing `published ... persistence is uncertain` may follow publication:
read the new revision and inspect INI before retrying; an error does not prove rollback.
New password/allowlist settings apply live; password changes revoke previous cookies.
Bind/port/base_path/TLS require full restart; startup values remain active until then.

`worker restarting` confirms command dispatch; use status to check readiness. Full
restart also responds before replacing the supervisor. Rejection/uncertainty appears
in status warnings; inspect unit/journal before retrying. A successful full restart
applies new listener settings and retains sessions with healthy persistent keys.


### Damaged key files

<!-- normative-sync: panel-key-storage-v1 -->

Identity, panel-secret and session keys are read as regular files of exactly 32 bytes. FIFOs, directories and dangling links are not missing keys and are never replaced automatically. Links to existing regular files remain supported; reading does not change their owner/mode. Verify ownership/permissions manually: generated files are private (0600), and the standard identity directory is 0700.

Legacy panel-secret migration holds the same lock as key creation: an already-published modern key takes precedence. A damaged or inaccessible legacy file requires recovering the original key; do not delete it to generate a new key when existing `password_enc` must remain decryptable. Key errors can disable reversible storage of a new password; its Argon2 hash remains a separate authentication mechanism. An unavailable session key is preserved without replacement; the panel uses its existing per-process-key fallback and logs a warning, so those cookies do not survive restart.

### Users API and live access

<!-- normative-sync: panel-user-mutations-v6 -->

User/group/limit mutation bodies must be objects; wrong types cannot become Unlimited or a successful no-op. `enabled` is boolean, `bandwidth` an object, password/hash strings, route gateway string/null. Configurations are saved only as INI.

A file entry overrides its namesake inline definition. Deleting this override is refused: it would restore inline access or previous group limits. Use Disable or remove the inline definition in server.conf.

After successful Users reload in the worker, removed/disabled users and entries forbidding the current profile lose open TCP/UDP sessions. Effective bandwidth, including group inheritance, applies to live sessions. API success confirms persistence and queued reload; new authentication readiness may follow later. Periodic sweep rechecks rights, quota and expiry. `burst_mbps` remains a stored legacy field; there is no separate burst enforcement.

After accepted SIGHUP, enable-user, disable-user, set-limit and set-bandwidth use
current inline users/groups. Removed inline accounts cannot return from the startup
snapshot; accounts added by reload can be managed without restarting the worker.
Rejected reload preserves the previous accepted auth configuration.

Changing effective user/group ACL, `client_subnets` or exit-default permission also
ends open sessions carrying old permissions. Reconnect to receive the new policy.
Rule order and duplicates do not affect sessions; a user ACL overrides its group.
Lowering `max_sessions` retains the newest devices on each profile and disconnects
older excess sessions. Bandwidth changes apply without disconnecting. `burst_mbps`
is a stored compatibility field with no separate data-plane burst control.

Waiting for the users-file lock is bounded to five seconds. Failure before `rename`
preserves old bytes. If rename has published INI but directory fsync fails, the API
returns an error with `published=true` and uncertain durability, reads back users
and attempts to queue worker reload. `reload_requested` reports queue success,
not application acknowledgement. Inspect saved INI and live client state before
retrying. Control commands also read back published users and never promise rollback.

Users displays effective bandwidth: a positive own cap, otherwise the group cap,
otherwise Unlimited. A zero own cap restores inheritance. The form submits the
enforced bandwidth limit. Values of the legacy `bandwidth.burst_mbps` setting stay
in existing INI files for compatibility.

Replacing a device, a fixed-IP holder or an older session at a full cap ends the
previous connection with `session_superseded`. Management-capable clients stop
retrying automatically; connect manually to return. Caps apply separately on each
profile. Narrowing allowed profiles disconnects only forbidden connections;
account deletion removes all its sessions.

Password reset during link issuance uses the same published-write recovery.
If fsync fails after rename, inspect `published`/`reload_requested` and reissue the
link without another reset: the persisted password can be recovered from the database.
