# OpenWrt SDK and standalone builds — October 2026

[Русский](../../ru/reports/OPENWRT-SDK-2026-10.md) · [Installation guide](../manuals/OPENWRT-INSTALL.md)

This report records the OpenWrt SDK 24.10.4 and standalone client checks during the 0.8.2 audit. Results apply to the recorded sources, tools and lab environments.

## Measured 0.8.2 ELF sizes

- **Disk space:** the 0.8.2 client ELF is 8.93 MiB (aarch64), 9.07 MiB (armv7),
  9.66 MiB (x86_64) or 10.87 MiB (mipsel). Also reserve space for dependencies,
  the previous binary and staging the replacement; the binary size alone is not
  an installation-space budget. On small-flash devices use **extroot** or a USB/`/opt` overlay.

## Compiler and intermediate build directory (development0.8.2)

The shared router build helper now resolves the selected pin's rustc with
`rustup which --toolchain ... rustc`, verifies the executable and passes it explicitly
to Cargo. Both `CARGO_TARGET_DIR` and `CARGO_BUILD_BUILD_DIR` point into the owned
run's target directory, so ordinary Cargo build.rustc/build.build-dir settings or
ambient build-dir cannot silently redirect these two inputs. Router CI follows
the same policy. The Linux `keenetic_verify.py` gate now uses Rust1.97.0 with its
installed Clippy component instead of the host default; missing compiler resolution
fails before Cargo. Wrapper/encoded Rust flags follow the shared policy.

This is scoped environment isolation, not a fully hermetic build. Cargo home/ancestor
configuration, forced environment, profile/source/linker overrides, PATH/shared
registry/tool caches and clean independent Qeli A/B still require qualification.
7 real-Cargo methods use dependency-free Linux fixtures; they do not certify a fresh
Qeli cross build, Zig invocation, SDK Rust toolchain or router ABI/runtime. See [Q31](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

The subsequent F361 runtime generation change has fresh GNU Rust1.97 unit/check/
production Clippy/fmt coverage. The preceding SDK1.89/musl qualification covers
the F358 source snapshot, not this subsequent source change. See [Q31](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

## Standalone helper release profile (development0.8.2)

Shared `scripts/router_toolchain.py` supplies child Cargo with the five explicit
canonical Cargo.toml release fields: lto=fat,codegen-units=1,opt-level=3,
strip=true,panic=abort. OpenWrt/Keenetic standalone helpers and the Linux host gate
override ambient profile values for these fields (including FFI panic=unwind),
Cargo home and ancestor config. Router CI gets the same set by running
`python3 scripts/router_toolchain.py --print-release-profile` from repository root.
FFI libraries retain their separate unwind policy; SDK feed profiles are unchanged.

Actual GNU Cargo mini-crates and a pinned Zig x86_64-musl mini-probe were tested,
not a new whole Qeli/cross/firmware build. Other profile keys, forced child env,
source/linker/PATH/caches and clean Qeli A/B are not fully isolated yet.

The shared standalone/host helper also remaps its private source root to
`/usr/src/qeli` in compiled source locations (`file!()`/panic diagnostics); actual
configuration paths stay unchanged. F365 verified two independent full x86_64-musl
Qeli builds with fresh target/Zig caches and identical offline registry copies:
byte-identical ELF, help/version and INI metadata PASS. This supersedes the earlier
A/B NOT_RUN statement only for this target/recipe; other targets, SDK/CI path policy
and arbitrary build environments remain separate. See the Q31 audit report.

### Audit update: standalone A/B and release preflight (7 October 2026)

Q31-V006 completes independent full A/B for aarch64, armv7 and mipsel; each pair
is byte-identical. Combined with the sealed, input-matched F365 x86_64 pair,
all four standalone targets have scoped A/B evidence. The six new ELF files also
pass static target admission and QEMU help/version/INI metadata checks. This
supersedes earlier other-target A/B NOT_RUN wording. QEMU parser checks do not
qualify firmware, router networking or the full SDK build/release pipeline.

For maintainers, `python scripts/release_preflight.py <branch>` runs optional
32-bit lab gate 2 when `QELI_LAB_PASS` is set. It rejects dirty source/participating
recipe inputs before SSH, freezes exact bytes from one committed `qeli/` Git
archive and builds a private checkout through the common pinned, locked one-job
router recipe. It checks fetched SHA256 and static target ELF and closes SSH on
success/error. `QELI_LAB_SRC` is obsolete. No artifacts are published; the private
checkout remains for inspection. Missing named tools may be installed by the
existing toolchain helper. Full live preflight/CI dispatch and SDK bootstrap/
source-pin/mirror release-cut remain separate release checks.


## OpenWrt release source admission (development 0.8.2)

Gate 3 in `scripts/release_preflight.py` now requires committed participating
inputs, one literal `:=` declaration per source/version/hash variable, a full
immutable commit SHA and the same committed `qeli/` tree as the candidate.
Branches, tags, abbreviated IDs, repeated/qualified/eval/define/undefine metadata,
missing or invalid Cargo `[package].version`, dirty inputs and Git errors refuse
release. Git commands use the repository root and a 30-second timeout.
An older commit with the same crate tree remains valid; matching HEAD exactly
is not required because writing the pin creates another commit.

Set `QELI_OPENWRT_SOURCE_ARCHIVE` to the local **SDK-generated Source archive**
before running preflight. Obtain its actual filename from package metadata,
produce/check it through the SDK download/check steps in the recipe, and commit
the matching source pin/hash. Gate 3 hashes the file and compares its SHA256 to
`PKG_MIRROR_HASH`; absent, empty, nonregular, linked, mismatched or observably
changing files refuse admission. No downloads, extraction or release publication
are performed. A syntactically valid hash alone no longer passes.
The gate checks mirror integrity; it does not reconstruct SDK archive generation,
compile the SDK Rust bootstrap, evaluate arbitrary Make/environment policy or
protect against privileged concurrent replacement after its final observation.
The development source pin/hash are unchanged; source/release-cut qualification
remains separate. Python 3.11 or newer is required for the TOML parser.

25 actual temporary-Git/local-file methods pass on Linux as uid/gid65534,
including four old fail-open reproductions and FIFO/link refusal. The normal CI
command runs 24 methods and explicitly skips only the opt-in historical-baseline
method; the baseline-enabled lab run executes all 25. Related18 CI and15 router
release methods pass. These checksum fixtures are not newly SDK-generated release
archives, and no actual release or GitHub Actions run is claimed.

## SDK archive checks before prepare and compile (development 0.8.2)

The actual 24.10.4 SDK Git fallback can return0 and unpack source despite an
incorrect PKG_MIRROR_HASH. Normal download need not even emit the CHECK warning.
Qeli now calls its build-only verify-source.sh in Hooks/Prepare/Pre and again at
Build/Compile entry, before any Cargo call or manifest projection. Copy this file
alongside the package Makefile as shown above; it is never installed on a router.
Missing/empty/nonregular/linked archive, malformed/nonmatching hash and hash-tool
failure refuse the build. Explicit SDK developer source overlays still work and
are not mirror-qualified release builds. A privileged change after the check or
arbitrary Make overrides is outside this protection.

For a release, pin the desired immutable source, run download, run the SDK check
with FIXUP=1, then independently verify the Source archive/hash and use
QELI_OPENWRT_SOURCE_ARCHIVE for release preflight. The direct package equivalent
used in the audit is `make -C package/qeli TOPDIR=/absolute/sdk download CHECK=1
FIXUP=1 -j1`; it exercises the SDK check/fixup machinery without a host build.
Development source pin/hash remain unchanged until an actual release cut.

The actual SDK generated the same archive twice from a private fixture commit
whose qeli/ tree matches the current candidate exactly. Prepare rejects a bad hash
before unpacking; valid prepare preserves that tree. GNU make exports the real
Compile macro, and an inert Cargo seam proves zero calls on bad hash and two on
valid hash. Actual SDK-generated archive passes the source gate.9 shell methods
pass on both dash/ash without root;25 source methods pass. This closes source
archive/prepare admission within scope, not full Rust bootstrap, new client
compilation/package installation, GitHub Actions or firmware qualification.

## Maintainer 32-bit preflight helper qualification (development 0.8.2)

The live Gate2 helper now passes actual ARMv7/MIPS release builds from the current
committed qeli/ tree, with the pinned maintainer Zig/Rust policy, downloaded SHA256
and static ELF checks.32 actual QEMU CLI/INI inspection executions pass without
root on cortex-a7/24Kc. This complements the SDK1.89 compiler/package scope above;
these two builds use the maintainer Zig recipe, not SDK Rust bootstrap.

The entire preflight/Actions workflow and production release-cut pin/hash remain
separate. QEMU CLI inspection does not qualify router VPN, TUN, firewall or firmware.
Raw logs/artifacts are retained, temporary lab build/emulation roots cleaned;
no published artifacts or production source pin/hash were changed.

## Stable source during release preflight

Run `python scripts/release_preflight.py <release-branch>` from a clean committed
working tree, including non-ignored untracked inputs. Preflight prints the admitted
commit and checks it between gates and after certification. Do not commit, edit or
switch branches while it runs; source drift returns FAIL and stops later gates.
The optional lab snapshot/report must carry that same commit. Ordinary gate failures
still accumulate; certification process timeout120 seconds also refuses release.
Ignored caches and a change reverted entirely inside one gate are outside this
boundary guard. Preflight does not lock Git or authorize publishing after later
changes. The lab gate remains optional; this does not replace actual SDK build,
release source pin/archive generation or a successful CI run for the exact commit.

## Actual SDK client package integration (8 October 2026)

The x86/64 OpenWrt24.10.4 SDK now has scoped source-to-IPK evidence: a private Git
fixture with the exact current qeli source tree, SDK-generated/admitted source archive,
prepare, real client-only Cargo build, GCC13.3 musl link, package install/dependency
check/strip and IPK generation. Nested GNU make exposed a broken sed anchor; Compile
now checks the exact accepted crate declaration before projection and uses a command
that survives SDK expansion. Six real-Cargo boundary cases passed.

The fresh IPK passed seven offline opkg install/upgrade/removal/corruption cases
with genuine OpenWrt rootfs/dependency packages and nine executions of its client
in isolated OpenWrt userspace. Both nft and legacy dependency providers passed.
No forced dependencies or invented installed records were used. The r2 artifact is
an upgrade test fixture. Firmware and VPN connectivity were not exercised.

This run used private official prebuilt Rust/std1.89.0 and a copied registry through
the direct SDK package entry; upstream Rust bootstrap, cold/hermetic compilation,
other SDK targets, production release pin/hash cut and a successful current Actions/
preflight are still unqualified. Production source pin/hash are unchanged. Use the
full SDK dependency graph for a release build; the audit's toolchain bootstrap shortcut
is not release certification. See [Q31](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

### Standalone 32-bit verification (8 October 2026)

After the publication-lock change, the current committed source was rebuilt through
Gate2 for ARMv7/MIPS. Both static ELF/SHA checks and32 QEMU CLI/INI cases pass on
cortex-a7/24Kc under uid65534. Fourteen additional executions check the exact
production publication-lock/budget modules in the same standalone release policy.
No new regression was found in this scope. This is neither the full cfg(test) suite
nor firmware/VPN networking, SDK Rust bootstrap or a new independent clean A/B.
Previous four-target A/B retains its original source/date. See
[Q31](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md) for artifacts and limits.


## Rust feed LLVM download failure (SDK24.10.4, 14 October 2026)

The pinned packages feed f1470815f41f uses Rust1.89.0 and
`--set=llvm.download-ci-llvm=true`. A real isolated Host/Compile attempt built
bootstrap successfully, then received HTTP404 for its pinned CI rust-dev artifact.
The Qeli client had not started compiling. Repeating the same download or changing
Qeli INI/DNS/firewall settings does not repair that dependency failure.

For a full source toolchain build, use a private SDK/feed copy and change only
`--set=llvm.download-ci-llvm=true` to `--set=llvm.download-ci-llvm=false` in
`feeds/packages/lang/rust/Makefile`, preserving the existing host/target flags and
source version/hash. Clean the Rust host package's own build state and reconfigure
before compiling; changing a generated bootstrap.toml alone may be overwritten by
Host/Configure. This selects bundled LLVM source compilation rather than the
unavailable CI binary. It requires additional build resources and a separately
validated Host/Compile/Host/Install and Qeli SDK package. The later qualified
Clang-host result below records that completed variant; preserve the pinned
source version/hash and explicit host/target configuration.

The already-qualified SDK/IPK run used a private official prebuilt Rust/std1.89.
That remains a package integration result, not proof of cold compiler bootstrap.
See [actual refusal and cleanup evidence](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

### Earlier bounded source-LLVM attempt (14 October 2026)

The private pinned feed's single `download-ci-llvm=false` change has now passed
actual prepare/configure and bootstrap compilation, then entered bundled LLVM
C++ compilation. Last recorded Ninja indicator: 548/3710. The owned time
guard stopped the bounded attempt; full LLVM/rustc/dist/Host/Install and final
cold SDK/IPK still need qualification. Original CI404 failure remains separate.
This confirms the configured download bypass, not a completed toolchain. The
production feed was not modified. See the [actual result and cleanup](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

### Later Clang source attempt: disk capacity limit (14 October 2026)

A private Clang19 GNU host variant reached LLVM operation 3340/3710,
then stopped at 1003.2 MiB free, below the 1024 MiB safety floor.
Rust stage2/dist and Host/Install did not complete. No subsequent cold SDK
package/opkg campaign started. The pinned Rust source/feed and musl target
compiler/linker were preserved; host cc/cxx and jobs=1 were explicit overrides.
The source compiler fallback remains unqualified on this lab.

The owned build root and unit were removed after archive verification;
only a 142834-byte evidence archive was retained locally. Before
retrying, provide a materially larger disk reserve. The Rust compiler guide
[recommends 30GB+ free disk](https://rustc-dev-guide.rust-lang.org/building/prerequisites.html);
that is general guidance, not a measured minimum for this pinned dist build.
See the [actual Clang disk failure](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).

### Exact GNU-host Clang configuration for the qualified variant

This configuration describes the x86_64 GNU build host and x86_64 musl target
used in the qualified source-bootstrap campaign. Other build hosts, firmware
and target architectures require separate validation.

Use a private SDK/feed copy with the pinned Rust source version/hash. Set the
Rust feed's existing `llvm.download-ci-llvm` argument to `false`, then complete
Host/Prepare and Host/Configure. In the resolved `rustc-1.89.0-src` directory,
edit the existing generated `config.toml` or `bootstrap.toml`; do not create a
second configuration file. The recorded GNU-host executables are
`/usr/bin/clang` and `/usr/bin/clang++`, both Clang 19.

The following shows only the entries to add or change **inside the existing
sections**, not a replacement for the complete configuration:

```toml
[build]
jobs = 1

[target.x86_64-unknown-linux-gnu]
cc = "/usr/bin/clang"
cxx = "/usr/bin/clang++"
```

Preserve all other configuration fields, including the GNU build/host triples,
the target list and the entire `[target.x86_64-unknown-linux-musl]` section.
The musl target keeps its SDK `x86_64-openwrt-linux-musl-gcc` / `g++` and gcc
linker; the host Clang selection must not replace those target tools.
Host/Configure can regenerate the file, so inspect the effective configuration
again if it runs after these edits.

Verify actual LLVM CMake compiler IDs/paths, completed Host/Compile and
Host/Install, installed Rust/Cargo 1.89, and the installed musl standard library
before using the toolchain for the Qeli SDK package. A successful intermediate
compiler or `Dist` message alone does not establish the complete result.

The 15 October source-bootstrap campaign completed LLVM/Rust Host/Compile and Host/Install. This qualifies the compiler configuration above, not a completed Qeli SDK package. The following SDK consumer failed at `defconfig`: its external PATH incorrectly prepended `staging_dir/host/bin`, causing OpenWrt prerequisite checks to resolve their own canonical symlinks. Enter the top-level SDK with external host tools in PATH (for example, private `deps/usr/bin:/usr/bin:/bin`), clear inherited `ORIG_PATH`, and let OpenWrt add its generated tools itself. Do not use `FORCE=1` to bypass these checks. The old consumer cleanup also deleted the installed compiler; logs remain, binaries are not reusable. See the dated Q31 report and source/compiler failure evidence.

### Qualified Clang-host source bootstrap (2026-10-15)

The later private SDK campaign completed LLVM source compilation, Rust1.89
stage2/dist and Host/Install, followed by the normal package/qeli/compile graph,
7 actual opkg and9 userspace/CLI/INI cases. It kept the pinned Rust source/feed
and musl target compiler/linker. In addition to download-ci-llvm=false, it
selected installed Clang19 as GNU host cc/cxx and jobs=1 in the generated
bootstrap configuration after Host/Configure. Edit the existing build/host
sections; a later Host/Configure can regenerate them. These are results from one controlled host, not a general minimum-resource promise.

The direct host-* goals and the root graph use different Rust installation stamp
locations (host versus hostpkg). R8 produced an IPK but exposed a masked
upstream Host/Install failure after dist autoremove and a post-check refusal.
The continuation verified the entire installed prefix against the qualified source-built
backup, explicitly imported only cache metadata into the root graph namespace,
and qualified normal graph reuse plus the same IPK runtime. The R9 refusal
on the SDK .built_check timestamp update remains historical; R10 recognizes
that normal metadata change while verifying contents and tool identity. This is an
explicit cache handoff, not a clean first bootstrap-to-root-graph run. Original
failures are retained. Future bootstrap/consumer runs must use a consistent
SDK graph namespace; do not infer installation success from make exit alone.

OpenWrt chroot checks require PATH=/usr/sbin:/usr/bin:/sbin:/bin. The lab
systemd manager uses a merged-/usr PATH without /bin; under that environment
opkg falsely reported malformed IPKs and timed out. A same-IPK negative and
positive probe isolated the cause. R13 normalized only the child environment
and passed all7 opkg and9 CLI cases; no host PATH, devices or procfs changed.

Both owned compiler/runtime roots and their large caches were archived and
removed after evidence verification. Original CI404, GCC OOM and bounded
partial outcomes retain their dates. Public source pin/hosted release
qualification remain open; physical router USER_EXCLUDED.
See the [qualified source compiler and SDK result](audit-0.8.2/AUDIT-Q31-OPENWRT-CONTROLS.md).
