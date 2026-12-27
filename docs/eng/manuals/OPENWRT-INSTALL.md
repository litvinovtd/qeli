# Installing the qeli client on OpenWrt

[Русский](../../ru/manuals/OPENWRT-INSTALL.md) · English

This guide covers the [published 0.8.6 Beta](https://github.com/litvinovtd/qeli/releases/tag/v0.8.6). Verify the package on your firmware before deploying it.

> **0.8.3 / issue #205:** install the updated binary **and** init script. The service
> passes the real `/var` target plus `/lib/qeli` as `STATE_DIRECTORY`; on standard
> OpenWrt this is `/tmp/lib/qeli`, not a new location. No unsafe directory is chmodded
> or adopted by init. Direct launches need the same environment; see
> [state storage and recovery](OPERATIONS.md#client-physical-route-recovery).
> With network namespaces enabled, managed routing requires `SO_NETNS_COOKIE`,
> including with `dns=off`. Since 0.8.4 a client may use a separate mode when the kernel
> is proven to lack `CONFIG_NET_NS`: boot-scoped routes, `dns=off`, firmware-managed
> DNS/sysctls. Hidden namespaces or access errors do not permit this fallback.
> [Compatibility requirements](KEENETIC-DEPLOY.md#kernels-without-network-namespaces-084).

> **0.8.2 audit scope.** Physical router tests were excluded from the agreed audit.
> SDK and isolated lifecycle evidence does not replace testing on your firmware.
> Install an artifact from an exact published release tag and verify architecture,
> TUN support and firewall/interface names. [Audit scope](../reports/audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

Two ways to install: **A) prebuilt binary** (fastest — hand-install + opkg deps) or
**B) from source** (proper feed package + `.ipk`). Both end with the same UCI/LuCI
config and a procd service.

---

## Choose route ownership

Matching 0.8.6 builds provide a **Router integration** section.
Check the available commands with `qeli-client router --help`. Direct Peer is
available on supported architectures. MIPS uses server forwarding.
[Direct Peer requirements](DIRECT-PEER.md#availability).

| Variant | Setting | Route/restriction owner |
|---|---|---|
| Manual, default | `router_routing=external`, `router_firewall=external` | Your scripts, mwan3/PBR, fw4 |
| Built-in | Both owners `client` + JSON for existing networks | Independent `qeli-router` and early `qeli-guard` |
| Mixed | One component external, one client | Separate owners; managed-route VPN-only requires managed firewall |

Per-network policies: `direct` uses WAN, `vpn_only` uses TUN and blocks WAN,
`vpn_fallback` permits WAN when VPN fails. These differ from global `gateway=1`:
managed routing requires `gateway=0`, `kill_switch=0`, `route_local=0`,
`dns=off/system`; the package sets `pull_routes=false`. Configure SSID/DHCP and
forwarding admission separately.

**[Step-by-step LuCI/UCI setup, dual-WAN JSON, confirmation and return to scripts](ROUTER-INTEGRATION.md#3-openwrt-configure-through-luci).**
The guide also covers mixed ownership, IPv6, DNS, credential storage and rollback
limits. Confirm changes within 120 seconds after checking a new management
connection. Stopping a process retains the guard; use
`/etc/init.d/qeli-router disable_policy` to restore manual ownership.

The basic `gateway=1` example below describes the older whole-LAN full-tunnel
setup. Use the linked procedure for managed per-network policies.

## 0. Prerequisites (on the router)

```sh
opkg update
opkg install kmod-tun ip-full iptables ip6tables ca-bundle
ls -l /dev/net/tun        # must exist (kmod-tun provides it)
```

- **Disk space:** check the binary size for your architecture. Reserve additional
  space for dependencies, the previous binary and staging the replacement. On small
  flash devices use **extroot** or a USB/`/opt` overlay.
- **Wire mode by CPU:** low-end **mipsel** (MT7621/7628) → `fake-tls` / `obfs` / `plain`
  (ChaCha20). `reality-tls` (double AEAD) is sane only on **aarch64** routers.

---

## A. Prebuilt binary (quick)

1. Pick your arch (`opkg print-architecture` / `uname -m`) and download the matching
   prebuilt `qeli-client-openwrt-<arch>` binary from **GitHub Releases** (aarch64 /
   x86_64 / mipsel / armv7, static musl), then copy it to the router:

   > `build/build_openwrt.py` is a **maintainer-internal** helper (it cross-builds on a
   > private lab host over SSH) — don't run it yourself; use the release binary here, or
   > build from source via the SDK (section B).
   >
   > This step used to `scp` out of `qeli-openwrt/dist/`, which is a **local build output
   > directory and is gitignored** — so it does not exist in a fresh checkout at all, and in
   > a maintainer's tree it holds whatever was built last (it was still carrying 0.7.13
   > binaries during 0.7.14). Take the binary from the Release you downloaded. Maintainers:
   > the published set for a version lives in `release/dist/v<version>/`, and that path is
   > version-explicit precisely so it cannot go quietly stale. (Audit 2026-08-01, §7.)

   ```sh
   # from your PC, from wherever you saved the download:
   scp qeli-client-openwrt-aarch64 root@192.168.1.1:/usr/bin/qeli-client
   # and the integration files, from a checkout of this repo:
   scp qeli-openwrt/files/qeli.init   root@192.168.1.1:/etc/init.d/qeli
   scp qeli-openwrt/files/qeli.config root@192.168.1.1:/etc/config/qeli
   scp qeli-openwrt/files/qeli.firewall.uci-defaults root@192.168.1.1:/etc/uci-defaults/99-qeli-firewall
   ```

2. On the router, fix perms and run the firewall-zone defaults once:

   ```sh
   chmod 755 /usr/bin/qeli-client /etc/init.d/qeli /etc/uci-defaults/99-qeli-firewall
   chmod 600 /etc/config/qeli
   sh /etc/uci-defaults/99-qeli-firewall      # creates the `qeli` fw zone (or runs on next boot)
   ```

3. Go to **§3 Configure**.

---

## B. From source (feed package + .ipk)

On a build host with the **OpenWrt SDK matching your firmware version and target**
and its pinned feeds (see the SDK verification scope below):

```sh
# 1. Add the rust + luci feeds (rust is needed to compile the client).
./scripts/feeds update -a && ./scripts/feeds install -a

# 2. Drop the package into the tree (symlink or copy this dir).
mkdir -p package/qeli
cp /path/to/qeli-openwrt/Makefile /path/to/qeli-openwrt/verify-source.sh package/qeli/
cp -r /path/to/qeli-openwrt/files package/qeli/files
cp -r /path/to/qeli-openwrt/luci-app-qeli package/luci-app-qeli

# 3. Select and build.
make menuconfig        # Network → VPN → <*> qeli ;  LuCI → Applications → luci-app-qeli
make package/qeli/compile V=s -j1
make package/luci-app-qeli/compile V=s -j1

# 4. The .ipk lands in bin/packages/<arch>/…  — install on the router:
# Use the actual output names; SDK24.10.4 uses <ver>-r<release>.
opkg install ./qeli_<ver>-r1_<arch>.ipk ./luci-app-qeli_<ver>-r1_all.ipk
```

> **Where's the Rust crate / Cargo.toml?** You don't place it — the package fetches it.
> `package/qeli/Makefile` clones the whole repo (`PKG_SOURCE_PROTO:=git`) and the Cargo
> project lives in the repo's `qeli/` subdir (`qeli/Cargo.toml`); the build cd's into it
> automatically. So `package/qeli/` only needs the `Makefile`, build-time `verify-source.sh` and `files/` — the crate comes
> from the git source, not from your local copy. (To build a LOCAL/modified crate instead,
> point `PKG_SOURCE_URL`/`PKG_SOURCE_VERSION` at your fork, or use `PKG_SOURCE_PROTO` with a
> local mirror.)

`opkg install` pulls `kmod-tun`/`ip-full`/`iptables` automatically and runs the
firewall-zone uci-default.

---

## 3. Configure

Get the connection bits from the server's link and the key from the server:

```sh
# on the SERVER:
qeli add-client router1 --link --host vpn.example.com   # prints a qeli:// link
qeli show-identity                                       # prints the public key to pin
```

Set non-secret options via **UCI** (or LuCI → Services → qeli VPN). Credentials
default to per-boot tmpfs files and never enter UCI. New integration supports
explicit `retain_secrets=1` storage in root-only persistent files;
[enable/delete retained copies](ROUTER-INTEGRATION.md#7-credentials-and-upgrades):

```sh
uci set qeli.main.server='vpn.example.com:443'
uci set qeli.main.user='router1'
printf '%s\n' '<password>' | /etc/init.d/qeli set_secret pass
uci set qeli.main.key='<64-hex server identity>'   # zero/empty = TOFU
uci set qeli.main.bind_static='1'                  # keep on with a real key (drop to 0 for TOFU)
uci set qeli.main.mode='fake-tls'
uci set qeli.main.sni='www.cloudflare.com'
uci set qeli.main.gateway='1'                      # 1 = route the WHOLE LAN through the tunnel
uci set qeli.main.dns='off'                        # leave the router's resolver alone
uci set qeli.main.enabled='1'
uci commit qeli
```

`gateway = 1` turns the router into a **full-tunnel gateway**: the firewall zone `qeli`
NATs the LAN out the tunnel. `gateway = 0` is split-tunnel (only the tunnel subnet +
pushed routes).

---

### Direct connections

In LuCI, open **Services → qeli VPN**. **Allow direct peer connections** appears when the installed client supports it. **Keep direct connections while idle** appears when the client supports idle renewal and direct connections are enabled. Save the settings and reconnect the client.

On compatible builds set `qeli.main.peer_direct`, `qeli.main.peer_direct_transport`, and optionally `qeli.main.peer_direct_cipher`. `qeli-client --print-peer-support` checks basic direct peer support. For an explicit cipher `qeli-client --print-peer-cipher-support` must print `true`. Keep the binary and the package in sync. If the binary lacks the selected feature, init retains the previous INI and reports the reason. For idle renewal set `qeli.main.peer_direct_idle=1` on both compatible clients. Check support with `qeli-client --print-peer-idle-support`. [Direct peer setup](DIRECT-PEER.md)

## 4. Run

```sh
/etc/init.d/qeli enable        # start on boot
/etc/init.d/qeli start
/etc/init.d/qeli status

logread -e qeli                # watch for "Auth OK"
ip addr show qeli0             # the tun should have an address
ip route                       # full-tunnel: 0.0.0.0/1 + 128.0.0.0/1 via qeli0
```

Verify egress from a LAN client (full-tunnel): its public IP should now be the server's.

```sh
# from a LAN PC:
curl -s https://api.ipify.org ; echo      # == server IP when gateway=1
```

---

## UDP buffers: 2 November 2026 dev change

The shared Linux client automatically tries `SO_RCVBUFFORCE` when the OS clips
the ordinary UDP receive request. It needs `CAP_NET_ADMIN` and an absent
`recv_buffer_size`; no separate UCI/sysctl configuration is required. All
architectures and UDP modes share it. Memory, handover and permission refusal
are accounted for. Earlier 0.8.4 binaries need an update containing this change.

Inspect `logread -e qeli`: `UDP socket buffers:` reports actual size and
`receive_set_method`. For `receive_clamped=true` or `receive_budget_limited=true`,
see [limits and diagnostics](UDP-BUFFERS.md).

## 5. Troubleshooting

| Symptom | Check |
|---|---|
| `/dev/net/tun missing` | `opkg install kmod-tun` |
| Stuck handshake on **LTE/4G WAN** | already mitigated (0.7.4 UDP fragmentation); confirm `proto`/`mode` match the server |
| `Auth` fails | `user`/`pass`/`key` mismatch; check `qeli show-identity` on the server |
| LAN has tunnel but no internet | firewall zone — `uci show firewall | grep qeli` should show `name 'qeli'`, `masq '1'`, and a `lan → qeli` forwarding; `fw4 reload` |
| Reconnect loops | check time sync (`ntpd`); the server log for the disconnect reason |
| Router DNS broken | set `dns='off'` so the client doesn't touch `resolv.conf` (dnsmasq owns it) |

Logs: `logread -e qeli`. Raise detail with `uci set qeli.main.log_level='debug'; /etc/init.d/qeli restart`.

`log_time_format` controls the timestamp the client itself prints (`none` |
`datetime` | `rfc3339` | `time` | `epoch`). It ships as `none` on purpose: procd
sends stderr to syslog, which already stamps each line, so any other value gives
you two timestamps per line in `logread`. Set `rfc3339` only if you forward these
logs off the router and need UTC that lines up with the server's.

## Configuration and service failure handling (development0.8.2)

Save & Apply edited fields before using the status controls. Connect/Disconnect
await UCI commit/confirmation before changing service state; Restart joins the same
queue in this page. Apply can include other staged UCI packages. A service error
is reported; it does not undo already committed autostart intent.

The init renderer publishes a complete0600 tmpfs INI by atomic rename. A normal
render failure keeps the previous file; MTU must be0(auto) or576..16602. A failed
firewall mutation/commit/reload stops startup and leaves a root-only tmpfs pending
marker so the next start retries; a successful no-op does not reload firewall.
Partial UCI changes are not rolled back automatically. After correcting the error,
restart qeli. This behavior is covered by shell/JavaScript fixtures; the historical
public0.8.0 hardware result above does not qualify these development changes on a
real router. See [Q31 audit evidence](../reports/audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

Development status polling reads init-visible UCI through the scoped service_status
RPC; it preserves staged form edits and displays unknown when the read fails.
Maintainer cross-build helpers reject target typos and setup/transfer failures;
Every run uploads this checkout into a fresh private directory. SHA256/ELF-checked
atomic artifact transfer does not qualify full ABI or real router runtime. Development tests execute pinned OpenWrt24.10/25.12 ucode/fs on a Linux host;
The native24.10 rpcd/ubus/UCI/session ACL path is tested in a private Linux chroot;
The actual non-PID1 procd API is qualified below. SDK package installation is qualified in isolated OpenWrt userspace below; firmware
runtime remains unqualified and USER_EXCLUDED.


The first-install firewall defaults use named package-owned sections. An existing
qeli zone is preserved. Failed UCI creation/commit or live firewall reload returns
failure and keeps /var/run/qeli/firewall-install-pending. Qeli start is blocked
while it exists: fix the reported error, rerun
`sh /etc/uci-defaults/99-qeli-firewall` successfully, then start qeli. Do not remove
the marker as a substitute for repair. Retry completes those sections without
duplicating devices/forwarding; this does not roll back partial UCI changes.
The marker is tmpfs state, not a persistent reboot recovery guarantee.

Each helper run allocates a private0700 directory under
/var/tmp/qeli-router-keenetic-XXXXXX or /var/tmp/qeli-router-openwrt-XXXXXX, uploads
the current checkout and uses its own target directory. --sync remains a
compatibility option; upload also happens without it. The old /opt/qeli-src and
shared Cargo.toml backup are no longer used. Manifest restriction to rlib affects
only that private copy. Upload/close failure leaves .router-sync-incomplete and
stops the run; retry creates a new checkout. Runs retain their directories for
diagnosis; after the run finishes, review and remove only its printed owned path.
They are not automatically removed. Qeli compilation uses --locked, --jobs1 and no incremental
cache. Separate runs may still share installed toolchains and Cargo download cache.

Before atomic publication, the same SHA256-bound snapshot must be a little-endian
ELF executable of the requested class/machine, with a file-backed executable entry,
no PT_INTERP or DT_NEEDED; ARMv7 must declare EABI5 hard-float. Failure preserves
the previous local binary, including when its hash would match the remote cache.
These checks do not prove musl identity, CPU ISA, full MIPS float ABI, reproducible
builds or firmware runtime. The shared router policy now selects Rust1.97.0, nightly-2026-06-10 for MIPS,
Zig0.13.0 and cargo-zigbuild0.23.0. Wrong identities fail; missing named components
are installed without changing the default Rust. Encoded/ambient Rust flags cannot
override the Qeli recipe; explicit MIPS soft-float is retained, compiler overrides
cleared and wrappers disabled. Global Cargo config/PATH/shared installations and
upload races remain outside a hermetic/reproducible-build guarantee. This policy
applies to maintainer helpers; the SDK retains its own Rust feed/toolchain. See [Q31](../reports/audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

The SDK package requires Cargo.lock before compilation and checks the client-only
graph with cargo metadata --locked before cargo install --locked --jobs1.
Missing/outdated lockfiles fail before installation. Keep the source SHA and
PKG_MIRROR_HASH release-cut steps; this check does not validate a real SDK package.

Secret deletion reports filesystem failure through both CLI and LuCI; an absent
file is a successful no-op. Removing the stored file does not stop the current
VPN or erase credentials already loaded by it; restart applies changes.
Legacy UCI migration retains /var/run/qeli/secret-migration-pending through failed
commit and retries on the next start even if staged options are already absent.
After fixing the storage/UCI error, retry start; this does not guarantee reboot
transactions or erase old flash blocks. Rotate migrated credentials.
Failed UCI loads or multiple qeli firewall zones reject start preparation. Standard
rc.common hooks return preparation/cleanup and actual ubus service submission
failures to the caller. Failed stop cleanup or service deletion submission blocks
the next start within that restart/reload call. An unavailable procd/service socket
is a command failure; fix the supervisor and retry. Successful submission still
does not confirm client initialization, completed cleanup or VPN connectivity.

Repeated `start` now compares the rendered INI and volatile password contents
through procd. Changed data replaces the process; identical data keeps its PID.
A secret write alone does not apply it. Failed start preparation refuses the
service replacement instead of removing a running instance; a render failure
keeps the previous INI. This does not roll back firewall/UCI changes or confirm
VPN readiness. Use `restart`/`reload` to request an explicit restart.

The development init renderer quotes string values and escapes double quotes
according to the shared INI parser. Literal quotes, backslashes and significant
edge whitespace in usernames or volatile obfs keys survive rendering. Enter raw
values through UCI/LuCI or the stdin secret command; do not add INI escaping there.
ASCII control characters remain rejected for secrets and stripped from ordinary
UCI values. This formatting rule does not make an invalid endpoint, logging mode
or other setting valid; the client still validates the resulting configuration.

The development secret RPC uses fixed init commands and passes credentials only
through stdin, compatible with the tested OpenWrt24.10/25.12 ucode revisions.
Secrets must contain 1..4096 UTF-8 bytes and no ASCII C0/DEL controls; the limit
counts bytes, not characters. Enter literal values without shell/INI escaping
into LuCI. A secret status of configured requires a readable regular file of
that size in the real runtime directory. Empty/oversize files, directories,
FIFOs and symlinks do not count. Linked runtime directories and non-regular or
linked secret destinations reject writes. Clearing secrets also rejects a linked
runtime directory to avoid deleting outside files; an absent directory is a no-op. Correct the unexpected filesystem
object before retrying; do not treat a failed write as an applied credential.
Host tests cover real ucode/fs and native24.10 rpcd/ubus/UCI/session ACL in a
private chroot. Separate tests exercise the actual official24.10.4 x86 procd
supervision API and rc.common with an inert client process: start/stop/reload,
respawn, autostart links and transport errors. Procd runs as a non-PID1 daemon;
these tests do not confirm VPN cleanup/connectivity, SDK installation, HTTP
serving, OpenWrt boot or router firmware behavior. Administrator path replacement
between checks and publication is outside this guarantee.

The LuCI package explicitly requires luci-base, rpcd-mod-ucode and ucode-mod-fs
along with qeli. An installation missing fs cannot register the Qeli RPC object.
Both secret fields validate ASCII controls, the UTF-8 byte limit and Unicode
before sending RPC. NUL is unsupported by ubus C-string transport: external RPC
producers must reject it before serialization, as it may otherwise truncate a
value before the Qeli handler receives it. Use valid text without control bytes.
LuCI session staging remains separate from init-visible configuration until
commit; administrative global CLI UCI staging is a different context and can be
init-visible before commit. Save & Apply the form before service controls.

### SDK package verification

Use the SDK matching your firmware version and target, with its pinned feeds.
The 7 October audit used official x86/64 SDK24.10.4: actual Qeli package metadata,
IPv6 Kconfig and LuCI IPK compilation/minification passed. A private default-n
Kconfig fixture covered the IPv4-only dependency branch; stock SDK fixes IPV6=y.
The package keeps virtual iptables providers and requests ip6tables only with IPV6.
LuCI IPK owner/URL use LUCI_MAINTAINER/LUCI_URL as required by luci.mk.

The pinned SDK Rust feed uses1.89.0; Cargo.toml declares no global rust-version.
The F358 client-bin source snapshot passed a GNU check and musl compile/link using stock Rust1.89.0,
SDK GCC13.3 and the exported SDK Build/Compile macro/profile. The fresh ELF passed
CLI/INI inspection in the official24.10.4 rootfs. This uses upstream prebuilt Rust
standard libraries; it does not certify SDK Rust bootstrap, the source-download/
release-cut pipeline, other SDK targets, VPN connectivity or router firmware.
Standalone maintainer builds retain Rust1.97.0 and their separate qualification.

The recipe projects only its private SDK Cargo.toml to rlib before metadata/install.
The canonical three-type declaration and an existing rlib declaration are accepted;
unknown declarations stop before Cargo. Unused cdylib/staticlib outputs are not
built or installed; the repository manifest/native ABI declarations remain unchanged.
Source tag/commit, PKG_SOURCE_DATE and source/mirror hashes must be verified at
release-cut. Use the Source filename from actual package metadata; do not assume
.tar.xz (SDK24.10.4 generates .tar.zst). See package/qeli/check FIXUP=1 guidance
in the recipe. Reject recursive-dependency diagnostics even if make returns0.

Three SDK checks and three actual IPK checks live in scripts/test_openwrt_sdk.py.
Run SdkTests only in a prepared owned SDK with .qeli-audit-sdk marker; it temporarily
changes/restores .config and Config-build.in. QELI_OPENWRT_LUCI_IPK selects the built
IPK for IpkTests, including the14 existing LuCI fixtures on its minified JS.
No installed router package is read. Offline opkg was subsequently qualified with
actual signed release dependencies in an official rootfs: nft/legacy providers,
install/upgrade/remove, modified UCI retention and0600 modes, and early refusals.
The initial empty-root failure is retained; live postinst/fw4/procd is unqualified.
Use a proper offline /target inside an owned chroot rather than offline-root /.
Six real-Cargo SDK macro tests live in scripts/test_openwrt_compile.py and require
explicit owned compiler/template fixtures. These do not run against a router. See [Q31 audit](../reports/audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

### HTTP/session audit scope

The actual OpenWrt24.10.4 uhttpd JSON-RPC bridge was tested on private Linux
namespace loopback against native rpcd/ucode/UCI, using the SDK-built LuCI IPK.
Six integration methods cover login, reader/writer permissions, unauthorized
requests, secrets, closed service verbs, session UCI apply/confirm, session-ID
impersonation rejection, revocation/idle expiry, static JS and malformed requests.
Restricted rpcd users need the corresponding read/write luci-base ACL in addition
to luci-app-qeli: the framework supplies UCI RPC methods, Qeli grants only qeli
config/object scope. Accessing a session refreshes idle expiry. Qeli ACL is unchanged.

Tests require root inside private mount AND network namespaces, loopback up,
QELI_OPENWRT_ROOTFS_TEMPLATE, QELI_OPENWRT_RPCD_TEMPLATE and QELI_OPENWRT_LUCI_IPK;
run scripts/test_openwrt_http.py only in an owned lab. No authentication bypass.
Service verbs use an inert adapter; no live VPN, browser login/DOM, TLS or whole-LuCI
cookie/CORS/CSRF policy is qualified by these API checks. Firmware remains excluded.
See [Q31 audit](../reports/audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

## Release build checks

The `scripts/router_toolchain.py` recipe enables `native-record-aead` for
`aarch64-unknown-linux-musl`. It reuses the existing Linux server record backend;
the packet format and authentication checks are unchanged. Other architectures
keep the existing portable backend. Ordinary `cargo build` and SDK builds do
not automatically enable this feature.

This reduces CPU cost; it does not guarantee zero UDP drops. Under load, check
UDP socket receive overflows, internal queues and reassembly separately. A
receiver running on the router itself consumes its CPU and does not replace
a test with an external LAN client. TUN MTU and the outer UDP payload budget
are independent; the server TUN MTU can also limit download segment size.

Maintainer Zig builds and router CI use `scripts/router_zig.py` with the pinned
native Zig. The adapter removes only the ignored `-Wl,-O1` linker option, including
in rustc response files. Rust optimization, fat LTO, linker diagnostics and exit
status are preserved. SDK builds keep their own toolchain.

Build from a clean, committed checkout. Generate the source archive with the
OpenWrt SDK and pass it to `python scripts/release_preflight.py <branch>` in
`QELI_OPENWRT_SOURCE_ARCHIVE`. Check that `PKG_SOURCE_VERSION` is a full commit
SHA, the archive carries the candidate's `qeli/` sources, and the archive
SHA-256 matches `PKG_MIRROR_HASH`. Keep the source unchanged until the check ends.
Run the SDK package build and target firmware checks separately.

The [October 2026 report](../reports/OPENWRT-SDK-2026-10.md) records the builds,
archive and preflight checks, and the LLVM download workaround.

## Outer UDP budget in UCI and LuCI

LuCI exposes **Outer UDP payload limit** and **Automatic UDP path probing**.
The init wrapper passes the UCI options into the runtime INI:

```sh
uci set qeli.main.udp_payload_size='0'
uci set qeli.main.mtu_probe='1'
uci commit qeli
/etc/init.d/qeli restart
```

For a measured conservative ceiling, set for example
`uci set qeli.main.udp_payload_size='1452'`, commit UCI and restart. A nonzero
`548..65507` size disables active probes regardless of `mtu_probe`. It includes
QUIC/obfs wrappers and excludes IP/UDP headers; `mtu` still controls the inner TUN.
`udp_payload_size=0` with `mtu_probe=0` selects the conservative548/1232-byte
family budget, not a1452-byte ceiling. See [CONFIG](CONFIG.md) for DATA_FRAG behavior.

Update both the client and init wrapper: an older wrapper may omit these UCI
options. Invalid numbers, overflows and invalid `mtu_probe` values are rejected
without replacing the previous runtime config. UDP sizing does not change the
choice between external hotplug/mwan3 scripts and built-in routing/firewall ownership.

For remote installation, save the previous executable, init and config, verify an
independent administrative path and arm an on-device rollback timer first. Confirm
after a fresh SSH login, useful transfers and an induced PMTU reduction. Preserve
existing monitor/hotplug contracts, including the PID-file format.
