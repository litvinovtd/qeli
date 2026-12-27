#!/usr/bin/env python3

import ast
import os
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import build_android_so_11 as android
import build_native_libs_p4 as desktop
import build_mac_universal as macpack


class NativeRecipeTests(unittest.TestCase):
    def test_android_direct_dependency_updates_have_verified_artifacts_and_runtime_notices(self):
        root = Path(__file__).resolve().parents[1]
        build = (root / "qeli-android/app/build.gradle.kts").read_text(encoding="utf-8")
        metadata = ET.parse(root / "qeli-android/gradle/verification-metadata.xml").getroot()
        namespace = {"v": "https://schema.gradle.org/dependency-verification"}
        self.assertEqual(metadata.findtext("v:configuration/v:verify-metadata", namespaces=namespace), "true")
        notices = (root / "qeli-android/gradle/licenses/maven-runtime.tsv").read_text(encoding="utf-8")
        for coordinate, extensions in (("androidx.core:core-ktx", ("aar", "module")),
                                       ("org.json:json", ("jar", "pom"))):
            declared = re.search(r'\("' + re.escape(coordinate) + r':([^"\s]+)"\)', build)
            self.assertIsNotNone(declared)
            group, name = coordinate.split(":")
            names = (name, "core") if name == "core-ktx" else (name,)
            for artifact_name in names:
                version = declared.group(1)
                with self.subTest(coordinate=f"{group}:{artifact_name}:{version}"):
                    components = [node for node in metadata.findall("v:components/v:component", namespace)
                                  if node.get("group") == group and node.get("name") == artifact_name
                                  and node.get("version") == version]
                    self.assertEqual(len(components), 1, "Review exact Maven hashes for new versions")
                    artifacts = {node.get("name"): node for node in components[0].findall("v:artifact", namespace)}
                    for extension in extensions:
                        member = f"{artifact_name}-{version}.{extension}"
                        self.assertIn(member, artifacts)
                        checksums = artifacts[member].findall("v:sha256", namespace)
                        self.assertTrue(checksums)
                        for checksum in checksums:
                            self.assertRegex(checksum.get("value", ""), r"^[0-9a-f]{64}$")
                    if group == "androidx.core":
                        self.assertIn(f"{group}:{artifact_name}:{version}\tApache-2.0\t", notices)

    def test_android_direct_dependency_updates_cover_all_locked_variants(self):
        root = Path(__file__).resolve().parents[1]
        build = (root / "qeli-android/app/build.gradle.kts").read_text(encoding="utf-8")
        rows = (root / "qeli-android/app/gradle.lockfile").read_text(encoding="utf-8").splitlines()
        for coordinate, required in (
            ("androidx.core:core-ktx", {"debugCompileClasspath", "releaseCompileClasspath",
                                       "debugRuntimeClasspath", "releaseRuntimeClasspath"}),
            ("org.json:json", {"debugUnitTestCompileClasspath", "releaseUnitTestCompileClasspath",
                               "debugUnitTestRuntimeClasspath", "releaseUnitTestRuntimeClasspath"}),
        ):
            with self.subTest(coordinate=coordinate):
                declared = re.search(r'\("' + re.escape(coordinate) + r':([^"\s]+)"\)', build)
                self.assertIsNotNone(declared)
                matching = [line for line in rows if line.startswith(coordinate + ":")]
                self.assertEqual(len(matching), 1, "Do not leave old versions in release/test locks")
                version, configurations = matching[0][len(coordinate) + 1:].split("=", 1)
                self.assertEqual(version, declared.group(1))
                self.assertTrue(required <= set(configurations.split(",")))
        core = re.search(r'^androidx\.core:core:([^=]+)=', "\n".join(rows), re.M)
        ktx = re.search(r'^androidx\.core:core-ktx:([^=]+)=', "\n".join(rows), re.M)
        self.assertIsNotNone(core)
        self.assertIsNotNone(ktx)
        self.assertEqual(core.group(1), ktx.group(1))

    def test_release_server_requires_jemalloc_but_client_builds_stay_isolated(self):
        root = Path(__file__).resolve().parents[1]
        main = (root / "qeli/src/main.rs").read_text(encoding="utf-8")
        makefile = (root / "qeli/debian/Makefile").read_text(encoding="utf-8")
        workflow = (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        lab_gate = (root / "scripts/lab_build_jemalloc.py").read_text(
            encoding="utf-8"
        )
        keenetic_gate = (root / "scripts/keenetic_verify.py").read_text(
            encoding="utf-8"
        )

        error = "release qeli server builds require --features jemalloc"
        self.assertIn('not(debug_assertions)', main)
        self.assertIn('not(feature = "jemalloc")', main)
        self.assertIn(f'compile_error!("{error}")', main)

        self.assertNotIn("CARGO_FEATURES", makefile)
        self.assertIn("deb: deb-portable", makefile)
        self.assertNotIn("cargo build --locked --release", makefile)
        self.assertIn(
            "cargo zigbuild --locked --release --features jemalloc,experimental-peer-control,experimental-peer-client --bin $(PACKAGE_NAME)",
            makefile,
        )

        self.assertIn("cargo check --locked --release --bin qeli", workflow)
        self.assertIn(error, workflow)
        self.assertIn(
            "cargo build --locked --bin qeli --release --features jemalloc",
            workflow,
        )
        self.assertIn("guard_ok = rc2 != 0", lab_gate)
        self.assertIn(error, lab_gate)
        self.assertIn(
            "cargo build --locked --release --features jemalloc --bin qeli", keenetic_gate
        )
        self.assertIn(
            '("server_build", "cargo build --locked --release --features jemalloc --bin qeli --jobs 1")',
            keenetic_gate,
        )


    def test_release_stripping_is_cross_target_safe(self):
        root = Path(__file__).resolve().parents[1]
        cargo_config = (root / "qeli/.cargo/config.toml").read_text(encoding="utf-8")
        manifest = (root / "qeli/Cargo.toml").read_text(encoding="utf-8")

        self.assertNotIn("link-arg=-s", cargo_config)
        release_profile = manifest.split("[profile.release]", 1)[1]
        self.assertIn("strip = true", release_profile)


    def test_macos_install_name_does_not_contain_build_pass_path(self):
        flags = desktop.macos_rust_flags()
        self.assertIn("-install_name,@rpath/libqeli.dylib", flags)
        self.assertNotIn("-no_uuid", flags)
        self.assertNotIn("desktop-a", flags)
        self.assertNotIn("desktop-b", flags)

    def test_native_builds_use_private_sources_and_one_job(self):
        class RecordingClient:
            def __init__(self):
                self.commands = []

            def checked(self, command, _label):
                self.commands.append(command)
                return ""

            def run(self, command):
                self.commands.append(command)
                return "CodeSignatureFlags(ADHOC)\n" * 2, 0

        client = RecordingClient()
        desktop.build_pass(client, "a", "1.97.0", 1)
        android.build_pass(client, "a", "1.97.0", 1)
        builds = [command for command in client.commands if "cargo +1.97.0" in command]
        self.assertEqual(len(builds), 3)
        for command in builds:
            self.assertIn("--jobs 1", command)
            self.assertNotIn("/opt/qeli-src", command)
            self.assertNotIn("/root/qeli-src", command)
            self.assertIn("/var/tmp/qeli-native-repro/", command)
        self.assertIn("--features transport-core-ffi,experimental-peer-client --lib", builds[-1])
        self.assertIn("--features transport-core-ffi,experimental-peer-client --lib", builds[1])
        self.assertIn("--features transport-core-ffi,experimental-peer-client --lib", builds[0])
        self.assertNotEqual(desktop.REMOTE_SOURCE, android.REMOTE_SOURCE)

    def test_independent_artifacts_still_have_distinct_storage(self):
        first = desktop.artifact_path("a", desktop.MAC_TARGET, "libqeli.dylib")
        second = desktop.artifact_path("b", desktop.MAC_TARGET, "libqeli.dylib")
        self.assertNotEqual(first, second)

    def test_rcodesign_textual_error_is_not_accepted_with_zero_exit(self):
        class FakeClient:
            def checked(self, _command, _label):
                return "normalized"

            def run(self, _command):
                return "Error: invalid signature", 0

        with self.assertRaisesRegex(RuntimeError, "rcodesign sign failed"):
            desktop.normalize_and_sign_macos(FakeClient(), "/tmp/libqeli.dylib", "a")

    def test_apk_rebuild_uses_strict_shared_lab_connection(self):
        source = (Path(__file__).parent / "rebuild_apk.py").read_text(encoding="utf-8")
        self.assertIn("from native_lab import connect_lab", source)
        self.assertIn("signer)} verify", source)
        self.assertIn("pull_verified_artifact", source)
        self.assertIn('SOURCE_PATHS = ("qeli", "qeli-android", "conformance", "LICENSE", "LICENSING.md")', source)
        self.assertIn('git(root, "archive", "--format=tar", commit', source)
        self.assertIn('validate_evidence(root, digest)', source)
        self.assertIn('qeli-android/app/gradle.lockfile', source)
        self.assertIn('qeli-android/gradle/verification-metadata.xml', source)
        self.assertIn('mktemp -d /var/tmp/qeli-apk-build.', source)
        self.assertIn('sha256sum --status -c source.sha256', source)
        self.assertIn("--max-workers=1", source)
        self.assertIn("-Xmx1536m", source)
        self.assertIn("splitlines()[-80:]", source)
        self.assertIn('local_run = "dist/"+snapshot["commit"]', source)
        self.assertNotIn('MIRRORED_SOURCE_TREES', source)
        self.assertNotIn('REMOTE_QELI = "/root/qeli-src"', source)
        self.assertNotIn("AutoAddPolicy", source)

        root = Path(__file__).resolve().parents[1]
        kotlin_fixtures = (
            "hkdf.json",
            "packet-decode.json",
            "prp-nonce.json",
            "quic.json",
            "replay-window.json",
            "udp-frag.json",
        )
        for name in kotlin_fixtures:
            fixture = (root / "conformance" / name).read_text(encoding="utf-8")
            self.assertIn('"kotlin"', fixture, f"{name} omits its Kotlin consumer")

    def test_macos_packaging_uses_checked_shared_lab_connection(self):
        source = (Path(__file__).parent / "build_mac_universal.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("from native_lab import connect_lab", source)
        self.assertIn("print-signature-info", source)
        self.assertIn("pull_verified_artifact", source)
        self.assertNotIn("AutoAddPolicy", source)

    def test_macos_packaging_batches_signing_and_accepts_adhoc_runtime_flag(self):
        self.assertIn("print-signature-info", macpack.REMOTE_SIGN_PY)
        self.assertIn('"CodeSignatureFlags(ADHOC"', macpack.REMOTE_SIGN_PY)
        source = Path(macpack.__file__).read_text(encoding="utf-8")
        self.assertIn("python3 sign_app.py", source)
        self.assertIn("remote_sha256(c, remote) != expected", source)

    def test_android_e2e_uses_current_abi_strict_ssh_and_exact_restore(self):
        source = (Path(__file__).parent / "e2e_final.py").read_text(encoding="utf-8")
        self.assertIn("from lab_common import LAB_CLI, LAB_SRV, connect", source)
        self.assertIn("Shared native transport active: ABI 0x1000a", source)
        self.assertIn("original_server_bytes", source)
        self.assertNotIn("AutoAddPolicy", source)

    def test_installer_formats_ipv6_authorities_and_public_panel_bind(self):
        root = Path(__file__).parent.parent
        source = (root / "install-qeli-server.sh").read_text(encoding="utf-8")
        self.assertIn('PUBLIC_AUTHORITY_HOST="[${PUBLIC_HOST}]"', source)
        self.assertIn('PUBLIC_PANEL_BIND="::"', source)
        self.assertIn('if [ -s /proc/net/if_inet6 ]; then', source)
        self.assertIn('ENABLE_IPV6_LISTENER=1', source)
        self.assertIn('listen = [::]:${PORT}', source)
        self.assertIn("qeli makes\n# that socket V6ONLY", source)
        self.assertIn(
            'apply_mss_clamp iptables PREROUTING "$MSS_INPUT_RULE" IPv4 server-to-client 1240',
            source,
        )
        self.assertIn(
            'apply_mss_clamp iptables OUTPUT "$MSS_RULE" IPv4 client-to-server 1240',
            source,
        )
        self.assertIn(
            'apply_mss_clamp ip6tables PREROUTING "$MSS6_INPUT_RULE" IPv6 server-to-client 1220',
            source,
        )
        self.assertIn(
            'apply_mss_clamp ip6tables OUTPUT "$MSS6_RULE" IPv6 client-to-server 1220',
            source,
        )
        self.assertIn('/etc/iptables/rules.v6', source)
        self.assertIn(
            'persist_new_ruleset iptables-save iptables-restore /etc/iptables/rules.v4 IPv4', source
        )
        self.assertIn(
            'persist_new_ruleset ip6tables-save ip6tables-restore /etc/iptables/rules.v6 IPv6', source
        )
        self.assertNotIn('iptables-save > /etc/iptables/rules.v4', source)
        self.assertNotIn('ip6tables-save > /etc/iptables/rules.v6', source)
        self.assertIn('ln "$tmp" "$destination"', source)
        self.assertIn('[ ! -s "$tmp" ]', source)
        self.assertIn('"$restore_cmd" --test <"$tmp"', source)
        self.assertNotIn('\n    netfilter-persistent save', source)
        self.assertIn('MSS_LAST_ADDED=0', source)
        self.assertEqual(source.count('record_mss_clamp "'), 4)
        self.assertIn('[ "$MSS_ADDED" = "1" ] || [ "$MSS6_ADDED" = "1" ]', source)
        self.assertIn('[ "$ENABLE_IPV6_LISTENER" = "1" ]', source)
        self.assertIn('--host "${PUBLIC_AUTHORITY_HOST}:${PORT}"', source)
        # Dependency installation is exercised by test_installer_admission.py;
        # do not require unconditional apt or a particular dependency command string.
        self.assertIn("command -v ip6tables", source)
        self.assertIn("ip6tables -t nat -S", source)
        self.assertIn("ip -6 route get 2606:4700:4700::1111", source)
        self.assertIn("ip -6 route show default dev", source)
        self.assertIn('ULA_HEX="$(openssl rand -hex 5)"', source)
        self.assertIn('ULA_SITE="fd${ULA_HEX:0:2}:${ULA_HEX:2:4}:${ULA_HEX:6:4}"', source)
        self.assertIn('s|fd71:e1:8000|${ULA_SITE}|g', source)
        self.assertIn("s/^tun.ip_mode = dual$/tun.ip_mode = ipv4/", source)
        self.assertIn("s/^routing.ipv6.mode = nat66$/routing.ipv6.mode = off/", source)
        self.assertIn("/^tun.ipv6_address =/d", source)
        self.assertIn("/^pool.ipv6.cidr =/d", source)

        for helper_name in ("prod_tcp_tune.py", "fix_prod_firewall.py"):
            helper = (root / "scripts" / helper_name).read_text(encoding="utf-8")
            self.assertIn("rules.v4.qeli.XXXXXX", helper)
            self.assertIn("iptables-restore --test", helper)
            self.assertIn('mv -f \\"$tmp\\" /etc/iptables/rules.v4; then :;', helper)
            self.assertIn('rm -f \\"$tmp\\"', helper)

    def test_desktop_ipv6_merge_keeps_persist_tun_plan_guard(self):
        root = Path(__file__).parent.parent
        for relative in (
            "qeli-win/QeliWin/Vpn/VpnTunnel.cs",
            "qeli-mac/QeliMac/Vpn/VpnTunnel.cs",
        ):
            source = (root / relative).read_text(encoding="utf-8")
            self.assertIn(
                "protected override bool SupportsPlanReplacementGuard => true;",
                source,
                relative,
            )
            self.assertIn(
                "protected override ulong NativeIpv6Capabilities(VpnConfig config)",
                source,
                relative,
            )

    def test_authoritative_session_teardown_joins_admission_transaction(self):
        root = Path(__file__).parent.parent
        cases = (
            (
                "qeli/src/server/handler.rs",
                "if was_last {",
                "profile.pool.lock().await.release",
            ),
            (
                "qeli/src/server/control.rs",
                "async fn kick_user_on_profiles(",
                "release_kicked_leases(profile, &kicked, &iroutes).await",
            ),
            (
                "qeli/src/server/mod.rs",
                "async fn enforce_usage_disconnects",
                "pool.release(&session.device_key)",
            ),
        )
        for relative, start_marker, release_marker in cases:
            source = (root / relative).read_text(encoding="utf-8")
            start = source.index(start_marker)
            body = source[start:source.index("\n}", start)]
            release = body.index(release_marker)
            admission = body.index("profile.admission.lock().await")
            self.assertLess(admission, release, relative)
            if relative == "qeli/src/server/control.rs":
                helper_start = source.index("async fn release_kicked_leases(")
                helper = source[helper_start:source.index("\n}", helper_start)]
                before_pool_release = helper[:helper.index("pool.release(&session.device_key)")]
            else:
                before_pool_release = body[admission:release]
            self.assertIn("program_client_subnet_routes(", before_pool_release, relative)

        route_programmer = (root / "qeli/src/server/client_subnet_routes.rs").read_text(
            encoding="utf-8"
        )
        self.assertIn("tokio::time::timeout", route_programmer)
        self.assertIn("kill_on_drop(true)", route_programmer)

    def test_failed_tcp_and_udp_admission_release_restored_device_lease(self):
        root = Path(__file__).parent.parent
        for relative in (
            "qeli/src/server/handler.rs",
            "qeli/src/server/udp_handler.rs",
        ):
            source = (root / relative).read_text(encoding="utf-8")
            error_check = source.index("if result.is_err()")
            release = source.index("pool.release(&dkey)", error_check)
            self.assertLess(error_check, release, relative)

    def test_udp_idle_reaper_joins_admission_before_releasing_device_lease(self):
        root = Path(__file__).parent.parent
        source = (root / "qeli/src/server/udp_handler.rs").read_text(encoding="utf-8")
        start = source.index("for (device_key, client_ip, session_id) in to_release")
        release = source.index("profile.pool.lock().await.release(&device_key)", start)
        admission = source.index("profile.admission.lock().await", start, release)
        iroute = source.index("program_client_subnet_routes(", release)
        guard_drop = source.index("drop(admission_guard)", iroute)
        self.assertLess(admission, release)
        self.assertLess(iroute, guard_drop)
        self.assertNotIn("spawn_client_route_teardown", source)

    def test_mobile_connection_properties_use_the_live_generation_snapshot(self):
        root = Path(__file__).parent.parent

        android_service = (root / "qeli-android/app/src/main/kotlin/com/qeli/QeliService.kt").read_text(
            encoding="utf-8"
        )
        android_view = (root / "qeli-android/app/src/main/kotlin/com/qeli/MainActivity.kt").read_text(
            encoding="utf-8"
        )
        self.assertIn("liveConnectionProperties = connectedConfig?.let", android_service)
        self.assertIn("liveConnectionProperties = null", android_service)
        self.assertIn("VpnServiceImpl.liveConnectionProperties", android_view)
        self.assertNotIn("ProtectionSummary.of(cfg, globalAllowLan())", android_view)

        ios_project = (root / "qeli-ios/project.yml").read_text(encoding="utf-8")
        packet_tunnel = ios_project.split("  QeliPacketTunnel:", 1)[1].split(
            "  QeliWidgets:", 1
        )[0]
        self.assertNotIn("- Model/Protection.swift", packet_tunnel)

        ios_engine = (root / "qeli-ios/QeliPacketTunnel/QeliNativeTunnelEngine.swift").read_text(
            encoding="utf-8"
        )
        ios_view = (root / "qeli-ios/QeliIOS/Views/ConnectionView.swift").read_text(
            encoding="utf-8"
        )
        ios_model = (root / "qeli-ios/QeliIOS/AppModel.swift").read_text(encoding="utf-8")
        self.assertIn("snapshot.liveConnectionProperties = liveConnectionProperties", ios_engine)
        self.assertIn("snapshot.liveConnectionProperties = nil", ios_engine)
        self.assertIn("model.tunnelSnapshot.liveConnectionProperties", ios_view)
        self.assertNotIn("VPNConfig(parsing: $0.configText)", ios_view)
        self.assertIn("updateCheckGeneration &+= 1", ios_model)
        self.assertIn("if updateCheckGeneration == generation", ios_model)
        self.assertIn("automaticUpdateChecked = false", ios_model)

    def test_gui_connection_logs_include_sanitized_username(self):
        root = Path(__file__).parent.parent
        android = (root / "qeli-android/app/src/main/kotlin/com/qeli/QeliService.kt").read_text(
            encoding="utf-8"
        )
        ios = (root / "qeli-ios/QeliPacketTunnel/QeliNativeTunnelEngine.swift").read_text(
            encoding="utf-8"
        )
        desktop = (root / "qeli-shared/QeliShared/Vpn/VpnTunnelBase.cs").read_text(
            encoding="utf-8"
        )

        self.assertIn("as user '${logValue(config.username)}'", android)
        self.assertIn("val config = activeConfig", android)
        self.assertIn("val username = logValue(config.username)", android)
        self.assertIn("Auth OK: user='$username'", android)
        self.assertIn("plan.connectionLog.forEach(::broadcastLog)", android)

        self.assertIn("as user '\\(Self.logValue(config.username))'", ios)
        self.assertIn("Auth OK: user='\\(Self.logValue(config.username))'", ios)
        self.assertIn("(plan.connectionLog ?? []).forEach", ios)

        self.assertIn("as user '{LogValue(config.Username)}'", desktop)
        self.assertIn("Auth OK: user='{LogValue(config.Username)}'", desktop)
        self.assertIn("foreach (string line in plan.ConnectionLog) Log(line)", desktop)

    def test_ios_retained_wire_primitives_are_test_only(self):
        root = Path(__file__).parent.parent
        ios_project = (root / "qeli-ios/project.yml").read_text(encoding="utf-8")
        app_target = ios_project.split("  QeliIOS:", 1)[1].split(
            "  QeliPacketTunnel:", 1
        )[0]
        test_target = ios_project.split("  QeliIOSTests:", 1)[1].split(
            "schemes:", 1
        )[0]
        self.assertIn("- Protocol", app_target)
        self.assertIn("- path: QeliCore/Protocol", test_target)

        protocol_dir = root / "qeli-ios/QeliCore/Protocol"
        for source in protocol_dir.glob("*.swift"):
            source_text = source.read_text(encoding="utf-8")
            self.assertNotIn("@testable import QeliIOS", source_text, source.name)
            self.assertIn("@testable import Qeli", source_text, source.name)

        tests_dir = root / "qeli-ios/QeliIOSTests"
        for source in tests_dir.glob("*.swift"):
            source_text = source.read_text(encoding="utf-8")
            self.assertNotIn("@testable import QeliIOS", source_text, source.name)
            if "@testable import" in source_text:
                self.assertIn("@testable import Qeli", source_text, source.name)

    def test_mobile_update_requests_cannot_migrate_to_the_physical_network(self):
        root = Path(__file__).parent.parent
        android_checker = (
            root / "qeli-android/app/src/main/kotlin/com/qeli/UpdateChecker.kt"
        ).read_text(encoding="utf-8")
        android_view = (
            root / "qeli-android/app/src/main/kotlin/com/qeli/MainActivity.kt"
        ).read_text(encoding="utf-8")
        self.assertIn("vpnNetwork.openConnection(URL(RELEASES))", android_checker)
        self.assertNotIn("URL(RELEASES).openConnection()", android_checker)
        self.assertIn("manager.allNetworks.filter", android_view)
        self.assertEqual(android_view.count("UpdateChecker.check(rawVersionName(), vpnNetwork)"), 2)
        self.assertIn("Revoking the opt-in also revokes an already-running request", android_view)

        ios_model = (root / "qeli-ios/QeliIOS/AppModel.swift").read_text(encoding="utf-8")
        disconnect = self.swift_method(ios_model, "disconnectManually")
        on_demand = self.swift_method(ios_model, "updateOnDemand")
        self.assertIn("try await tunnelManager.updateOnDemand", on_demand)
        self.assertLess(disconnect.index("try await updateOnDemand("),
                        disconnect.index("try await connectionCommands.stop("))
        self.assertLess(disconnect.index("await self.cancelUpdateCheckBeforeTunnelTeardown()"),
                        disconnect.index("self.tunnelManager.disconnect()"))
        sequence = (root / "qeli-ios/QeliCore/VPN/ConnectionCommandSequence.swift").read_text(
            encoding="utf-8"
        )
        command = self.swift_method(sequence, "stop")
        self.assertLess(command.index("await prepare()"), command.index("stopTunnel()"))
        self.assertNotIn("profile.configText", disconnect)
        self.assertIn("await task?.value", ios_model)
        self.assertIn("Turning the opt-in off revokes an in-flight", ios_model)
        self.assertIn("updateTeardownsInProgress", disconnect)
        self.assertIn("updateTeardownsInProgress == 0", ios_model)
        ios_checker = (root / "qeli-ios/QeliIOS/Support/UpdateChecker.swift").read_text(
            encoding="utf-8"
        )
        self.assertIn("waitsForConnectivity = false", ios_checker)
        self.assertIn("multipathServiceType = .none", ios_checker)
        ios_manager = (root / "qeli-ios/QeliCore/VPN/TunnelManager.swift").read_text(
            encoding="utf-8"
        )
        stop = self.swift_method(ios_manager, "disconnect")
        self.assertLess(stop.index("publish(value)"), stop.index("stopVPNTunnel()"))

    def swift_method(self, source, name):
        match = re.search(rf"^    (?:private )?func {re.escape(name)}\(.*?^    }}", source, re.M | re.S)
        self.assertIsNotNone(match, f"Swift method {name} is missing")
        return match.group()

    def test_ios_profile_ping_does_not_probe_a_listener_on_the_inner_gateway(self):
        root = Path(__file__).parent.parent
        model = (root / "qeli-ios/QeliIOS/AppModel.swift").read_text(encoding="utf-8")
        run_probe = model.split("private func runProbe(_ profile: Profile) async", 1)[1].split(
            "func pingAll()", 1
        )[0]
        active, offline = run_probe.split("} else if config.isUDP {", 1)
        self.assertIn(
            "if phase.isActive && profile.id == tunnelSnapshot.displayedProfileID(selected: activeID)",
            active,
        )
        snapshot = (root / "qeli-ios/QeliCore/Model/TunnelSnapshot.swift").read_text(
            encoding="utf-8"
        )
        displayed = self.swift_method(snapshot, "displayedProfileID")
        self.assertIn("phase.isActive ? (profileID ?? selected) : selected", displayed)
        self.assertIn("result = .activeTunnel(phase)", active)
        self.assertNotIn("ReachabilityProbe.tcp(", active)
        self.assertNotIn("QeliNativeCore.udpProbe(", active)
        self.assertIn("QeliNativeCore.udpProbe(", offline)
        self.assertIn("config: profileText", offline)
        self.assertIn("host: config.serverAddress, port: config.port", offline)
        self.assertNotIn("tunnelSnapshot.tunnelGateway", run_probe)
        self.assertNotIn("gateway(forClientAddress:", run_probe)
        self.assertIn("probeRevision == revision", run_probe)
        self.assertIn("tunnelSnapshot.phase == phase", run_probe)
        self.assertIn("tunnelSnapshot.connectedAt == connectedAt", run_probe)

    def test_client_subnet_admission_is_non_destructive_and_fail_closed(self):
        root = Path(__file__).parent.parent
        handler = (root / "qeli/src/server/handler.rs").read_text(encoding="utf-8")
        programmer = (root / "qeli/src/server/client_subnet_routes.rs").read_text(
            encoding="utf-8"
        )
        self.assertIn('if add { "add" } else { "del" }', programmer)
        self.assertIn('["-batch", "-"]', programmer)
        self.assertIn("refusing to replace or adopt unowned host route", programmer)
        self.assertIn("host route ownership changed", programmer)
        self.assertIn("const METRIC: u32 = 42760;", programmer)
        self.assertIn("rollback(family, &pending", programmer)
        self.assertIn('rollback("-4", &added_v4', programmer)
        self.assertIn("cannot install client_subnet", handler)
        self.assertIn("program_client_subnet_routes(true, &programmed_client_routes", handler)

        udp = (root / "qeli/src/server/udp_handler.rs").read_text(encoding="utf-8")
        self.assertIn("UDP: refusing client", udp)
        self.assertIn("program_client_subnet_routes(true, &programmed_iroutes", udp)

        users = (root / "qeli/src/config/users.rs").read_text(encoding="utf-8")
        self.assertIn("CLIENT_SUBNET_BUDGET_BYTES", users)
        self.assertIn("client_subnet list uses {} bytes; maximum is {}", users)

    def test_openwrt_renders_ipv6_and_dns_as_unambiguous_flat_ini_keys(self):
        root = Path(__file__).parent.parent
        defaults = (root / "qeli-openwrt/files/qeli.config").read_text(encoding="utf-8")
        init = (root / "qeli-openwrt/files/qeli.init").read_text(encoding="utf-8")
        firewall_defaults = (root / "qeli-openwrt/files/qeli.firewall.uci-defaults").read_text(
            encoding="utf-8"
        )
        luci = (
            root
            / "qeli-openwrt/luci-app-qeli/htdocs/luci-static/resources/view/qeli/config.js"
        ).read_text(encoding="utf-8")

        self.assertIn("option ipv6 'auto'", defaults)
        self.assertIn("option dns 'off'", defaults)
        self.assertIn("list dns_servers '1.1.1.1'", defaults)
        self.assertIn("config_list_foreach main dns_servers append_dns_server", init)
        self.assertIn('ini_kv dns "$dns_mode"', init)
        self.assertIn('ini_kv dns_servers "$dns_servers"', init)
        self.assertIn('ini_kv ipv6 "$ipv6"', init)
        self.assertIn("form.ListValue, 'dns'", luci)
        self.assertIn("form.DynamicList, 'dns_servers'", luci)
        self.assertIn("mtu >= 576 && mtu <= 16602", luci)
        self.assertIn('valid_qeli_dev "$dev" ||', init)
        self.assertIn('render_conf admit_client_config || return 1', init)
        admission = init.split('admit_client_config() {', 1)[1].split('\n}', 1)[0]
        self.assertIn('"$BIN" --config "$1" --print-gateway-owner', admission)
        self.assertIn('sync_firewall_device "$@"', admission)
        self.assertLess(admission.index('--print-gateway-owner'),
                        admission.index('sync_firewall_device "$@"'))
        self.assertIn('qeli*) ;;', firewall_defaults)
        self.assertIn("/^qeli[A-Za-z0-9._-]{0,11}$/", luci)
        self.assertNotIn("o.datatype = 'maxlength(15)'", luci)

    def test_keenetic_attach_recipe_transfers_both_families_and_mtu_without_loop(self):
        hook = (
            Path(__file__).parent.parent / "release/keenetic/opkgtun/010-qeli.sh"
        ).read_text(encoding="utf-8")
        self.assertIn("s/^ipv4=", hook)
        self.assertIn("s/^ipv6=", hook)
        self.assertIn("s/^mtu=", hook)
        self.assertIn('ipv6 address $IP6', hook)
        self.assertIn('ip mtu $MTU', hook)
        self.assertNotIn('ipv6 force-default', hook)
        self.assertNotIn('ip route default $NDM_IF', hook)

    def test_installer_selects_and_verifies_the_host_deb_architecture(self):
        source = (Path(__file__).parent.parent / "install-qeli-server.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('HOST_DEB_ARCH="$(dpkg --print-architecture)"', source)
        self.assertIn('endswith("_" + $arch + ".deb")', source)
        # Package name/architecture/status admission is exercised with real dpkg
        # in test_installer_admission.py rather than matching a helper variable.

    def test_release_checksum_is_lf_only_and_installer_handles_crlf_defensively(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            asset_dir = Path(tmp)
            (asset_dir / "qeli.deb").write_bytes(b"release payload")
            subprocess.run(
                [sys.executable, str(root / "scripts/gen_checksums.py"), str(asset_dir)],
                check=True,
                capture_output=True,
                text=True,
            )
            sums = (asset_dir / "SHA256SUMS").read_bytes()
            self.assertIn(b"  qeli.deb\n", sums)
            self.assertNotIn(b"\r", sums)

        installer = (root / "install-qeli-server.sh").read_text(encoding="utf-8")
        self.assertIn('sub(/\\r$/, "", $2)', installer)
        self.assertEqual(installer.count("_checksum_for \"$"), 2)

        workflow = (root / ".github/workflows/release-attest.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("grep -q $'\\r' SHA256SUMS", workflow)

    def test_installer_strictly_validates_the_final_mutated_config_before_restart(self):
        source = (Path(__file__).parent.parent / "install-qeli-server.sh").read_text(
            encoding="utf-8"
        )
        validation = source.index('qeli check-config --config "$CONF"')
        restart = source.index("systemctl restart qeli")
        self.assertLess(validation, restart)
        # Failure, publication and restart ordering are exercised by the isolated
        # installer config suite; do not bind the contract to error wording.

    def test_config_matrix_uses_strict_server_client_and_users_validation(self):
        source = (Path(__file__).parent / "config_functest.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('CFG.glob("server*.conf")', source)
        self.assertIn('CFG.glob("client*.conf")', source)
        self.assertIn("check-config --client", source)
        self.assertIn('users_remote = "/tmp/pv-users.conf"', source)
        self.assertNotIn("timeout 3", source)
        self.assertNotIn("pkill -9 -x qeli", source)
        self.assertIn("SERVER_PID", source)
        self.assertIn("client_active_units", source)
        self.assertIn("nohup setsid", source)
        self.assertIn(r'kill -TERM -- \"-$p\"', source)
        self.assertIn(r'kill -KILL -- \"-$p\"', source)
        self.assertIn(r'readlink -f \"/proc/$p/exe\"', source)
        self.assertIn(r'[ \"$pgid\" = \"$p\" ]', source)

        main_source = (Path(__file__).parent.parent / "qeli/src/main.rs").read_text(
            encoding="utf-8"
        )
        self.assertIn("server::load_users_db_for_runtime(&cfg).map_err", main_source)
        self.assertNotIn("valid empty first install", main_source)

        multiprofile = (Path(__file__).parent / "pool2_multiprofile.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("client_active_units", multiprofile)
        self.assertIn("nohup setsid", multiprofile)
        self.assertIn(r'kill -TERM -- \"-$p\"', multiprofile)
        self.assertIn(r'kill -KILL -- \"-$p\"', multiprofile)
        self.assertIn(r'readlink -f \"/proc/$p/exe\"', multiprofile)
        self.assertIn(r'[ \"$pgid\" = \"$p\" ]', multiprofile)

    def test_linux_matrix_uses_the_configured_management_route_end_to_end(self):
        source = (Path(__file__).parent / "e2e_linux_prod_matrix.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('MGMT_IP_ROUTE = "ip -6 route"', source)
        self.assertIn("f\"{MGMT_IP_ROUTE} show {shlex.quote(MGMT_ROUTE_PREFIX)}\"", source)
        self.assertIn("f\"{MGMT_IP_ROUTE} add {MGMT_ROUTE_COMMAND}\"", source)
        self.assertIn("f\"{MGMT_IP_ROUTE} del {MGMT_ROUTE_COMMAND}", source)

    def test_active_release_scenarios_are_checkout_and_tool_path_neutral(self):
        root = Path(__file__).resolve().parents[1]
        forbidden_checkout = "C:" + "\\Users\\" + "litvi"
        for recipe in (root / "scripts").glob("*.py"):
            source = recipe.read_text(encoding="utf-8")
            self.assertNotIn(forbidden_checkout, source, str(recipe.relative_to(root)))
        android = (root / "scripts/e2e_android_prod_lifecycle.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('os.environ.get("QELI_ADB"', android)
        self.assertIn("command -v {quoted}", android)
        self.assertNotIn('shutil.which("adb")', android)

    def test_installer_e2e_fails_closed_on_any_red_case(self):
        source = (Path(__file__).parent / "pool0b_installer_full.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('and A["panel"]', source)
        self.assertIn('and A["panel_bind"]', source)
        self.assertIn('and A["version"]', source)
        self.assertIn('if passed != len(results):', source)
        self.assertIn('raise RuntimeError("one or more installer scenarios failed")', source)
        self.assertIn("def dns_resolves", source)
        self.assertNotIn("| head -1 || echo FAIL", source)

    def test_native_recipes_require_abi_1_17_carrier_exports_without_changing_jni(self):
        source = (Path(__file__).parent / "build_android_so_11.py").read_text(
            encoding="utf-8"
        )
        self.assertEqual(desktop.EXPECTED_CLIENT_EXPORTS, "23")
        self.assertEqual(desktop.EXPECTED_WINDOWS_CLIENT_EXPORTS, "24")
        desktop_source = (Path(__file__).parent / "build_native_libs_p4.py").read_text(encoding="utf-8")
        self.assertIn("qeli_client_set_windows_peer_policy$", desktop_source)
        self.assertIn('peer_policy.strip() != "1"', desktop_source)
        self.assertIn('EXPECTED_CLIENT_EXPORTS = "23"', source)
        self.assertIn('EXPECTED_JNI_EXPORTS = "22"', source)
        jni_source = (Path(__file__).resolve().parents[1] / "qeli/src/transport_core/jni.rs").read_text(encoding="utf-8")
        self.assertEqual(jni_source.count('pub extern "system" fn Java_com_qeli_TransportCore_'), 22)
        self.assertIn("core.strip() != EXPECTED_CLIENT_EXPORTS", source)
        self.assertIn("jni.strip() != EXPECTED_JNI_EXPORTS", source)
        for recipe in ["build_android_so_11.py", "build_native_libs_p4.py"]:
            checked_source = (Path(__file__).parent / recipe).read_text(encoding="utf-8")
            self.assertIn("qeli_client_carrier_diagnostics$", checked_source)
            self.assertIn('carrier.strip() != "1"', checked_source)
        ios = (Path(__file__).resolve().parents[1] / "qeli-ios/build_native.sh").read_text(encoding="utf-8")
        self.assertIn("for target in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios", ios)
        self.assertIn("rustup component add llvm-tools", ios)
        self.assertIn('/lib/rustlib/$RUST_HOST/bin/llvm-nm', ios)
        self.assertIn('sh "$ROOT/../scripts/check_ios_native_exports.sh"', ios)
        self.assertNotIn("xcrun nm", ios)

    def test_ios_carrier_header_exactly_mirrors_the_public_abi(self):
        root = Path(__file__).resolve().parents[1]
        public = (root / "qeli/include/qeli_transport_core.h").read_bytes()
        mirror = (root / "qeli-ios/QeliCore/Native/include/qeli_transport_core.h").read_bytes()
        self.assertEqual(public, mirror)
        self.assertIn(b"QELI_CLIENT_ABI_VERSION UINT32_C(0x00010011)", public)
        self.assertIn(b"QELI_CORE_CARRIER_DIAGNOSTICS = UINT64_C(1) << 16", public)

    @unittest.skipUnless(os.name == "posix", "requires a POSIX shell")
    def test_ios_archive_gate_requires_success_and_a_defined_carrier_symbol(self):
        root = Path(__file__).resolve().parents[1]
        gate = root / "scripts/check_ios_native_exports.sh"
        with tempfile.TemporaryDirectory(prefix="qeli ios symbols ") as directory:
            tool = Path(directory) / "llvm-nm"
            archive = Path(directory) / "libqeli core.a"
            archive.touch()
            tool.write_text(
                '#!/bin/sh\n'
                'test "$1" = --extern-only && test "$2" = --defined-only || exit 9\n'
                'test -f "$3" || exit 8\n'
                'printf "%s\\n" "$QELI_TEST_SYMBOLS"\n'
                'exit "$QELI_TEST_NM_STATUS"\n',
                encoding="utf-8",
            )
            tool.chmod(0o755)
            for symbols, status, accepted in (
                ("00000000 T _qeli_client_carrier_diagnostics", 0, True),
                ("-------- T _qeli_client_carrier_diagnostics", 0, True),
                ("         U _qeli_client_carrier_diagnostics", 0, False),
                ("00000000 t _qeli_client_carrier_diagnostics", 0, False),
                ("00000000 T _qeli_client_carrier_diagnostics_old", 0, False),
                ("00000000 T _qeli_client_carrier_diagnostics", 1, False),
                ("", 0, False),
            ):
                with self.subTest(symbols=symbols, status=status):
                    result = subprocess.run(
                        ["sh", str(gate), str(tool), str(archive)],
                        env={**os.environ, "QELI_TEST_SYMBOLS": symbols,
                             "QELI_TEST_NM_STATUS": str(status)},
                        capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def test_export_guards_reject_missing_carrier_symbol_even_when_counts_match(self):
        class ExportClient:
            def __init__(self, missing):
                self.missing = missing

            def checked(self, _command, label):
                if label.endswith("carrier diagnostics export"):
                    return "0" if label.startswith(self.missing) else "1"
                if label == "Windows Software Device callback export":
                    return "1"
                if label == "Windows Direct Peer firewall callback export":
                    return "0" if self.missing == "Windows Direct Peer" else "1"
                if label.endswith("Reality exports"):
                    return "6"
                if label.endswith("client exports"):
                    return "24" if label.startswith("Windows") else "23"
                if label.endswith("JNI exports"):
                    return "22"
                if label.endswith("configuration editor export") or label.endswith("configuration JNI export"):
                    return "1"
                if label.endswith("architecture probe"):
                    return "universal x86_64 arm64"
                if label.endswith("stat"):
                    return "12345"
                raise AssertionError(f"unexpected export query: {label}")

        for missing in ["Windows", "macOS"]:
            with self.subTest(platform=missing):
                with self.assertRaisesRegex(RuntimeError, "ABI 1.17 carrier diagnostics API"):
                    desktop.verify_exports(ExportClient(missing))
        for missing in android.ABIS:
            with self.subTest(platform=missing):
                with self.assertRaisesRegex(RuntimeError, "ABI 1.17 carrier diagnostics API"):
                    android.verify_exports(ExportClient(missing))
        with self.assertRaisesRegex(RuntimeError, "Direct Peer firewall callback"):
            desktop.verify_exports(ExportClient("Windows Direct Peer"))

    def test_windows_export_guard_rejects_missing_swdevice_bridge(self):
        class ExportClient:
            def checked(self, _command, label):
                if label == "Windows Software Device callback export":
                    return "0"
                if label.endswith("Reality exports"):
                    return "6"
                if label.endswith("client exports"):
                    return "23"
                if label.endswith("stat"):
                    return "12345"
                return "1"

        with self.assertRaisesRegex(RuntimeError, "Software Device callback bridge"):
            desktop.verify_exports(ExportClient())

    def test_native_library_target_avoids_qeli_executable_pdb_collision(self):
        root = Path(__file__).resolve().parents[1]
        manifest = (root / "qeli/Cargo.toml").read_text(encoding="utf-8")
        desktop_source = (root / "scripts/build_native_libs_p4.py").read_text(
            encoding="utf-8"
        )
        android_sources = [
            (root / "scripts/build_android_so_11.py").read_text(encoding="utf-8"),
            (root / "scripts/build_so_aes.py").read_text(encoding="utf-8"),
        ]
        mac_standalone = (root / "qeli-mac/build_dylib.sh").read_text(encoding="utf-8")
        ios_standalone = (root / "qeli-ios/build_native.sh").read_text(
            encoding="utf-8"
        )

        library = manifest.split("[lib]", 1)[1].split("[[bin]]", 1)[0]
        self.assertIn('name = "qeli_core"', library)
        self.assertIn('name = "qeli"', manifest.split("[[bin]]", 1)[1])
        self.assertIn("qeli_core.dll", desktop_source)
        self.assertIn("libqeli_core.dylib", desktop_source)
        self.assertIn("qeli.dll", desktop_source)
        self.assertIn("libqeli.dylib", desktop_source)
        for source in android_sources:
            self.assertIn("libqeli_core.so", source)
            self.assertIn("libqeli.so", source)
        self.assertIn("release/libqeli_core.dylib", mac_standalone)
        self.assertIn('"$DEST/libqeli.dylib"', mac_standalone)
        self.assertIn("release/libqeli_core.a", ios_standalone)
        self.assertIn('"$BUILD/device/libqeli.a"', ios_standalone)
        self.assertIn('"$BUILD/simulator/libqeli.a"', ios_standalone)

    def test_fuzz_harnesses_use_the_renamed_library_crate(self):
        root = Path(__file__).resolve().parents[1]
        manifest = (root / "qeli/fuzz/Cargo.toml").read_text(encoding="utf-8")
        self.assertIn("[dependencies.qeli_core]", manifest)
        self.assertIn('package = "qeli"', manifest)

        targets = sorted((root / "qeli/fuzz/fuzz_targets").glob("*.rs"))
        self.assertTrue(targets)
        for target in targets:
            source = target.read_text(encoding="utf-8")
            self.assertNotIn("qeli::", source, target.name)
            self.assertIn("qeli_core::", source, target.name)


    def test_retired_lab_rebuild_refuses_before_optional_imports(self):
        script = Path(__file__).parent / "lab_sync_build.py"
        # -S omits Paramiko: a refusal must happen before imports or SSH, even
        # for old package commands and --help. No lab credentials are required.
        for arguments in ([], ["--help"], ["package"], ["--unknown"]):
            with self.subTest(arguments=arguments):
                result = subprocess.run(
                    [sys.executable, "-S", "-B", str(script), *arguments],
                    capture_output=True, text=True, encoding="utf-8", timeout=10,
                )
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertTrue(result.stderr.startswith("RETIRED:"), result.stderr)
                self.assertNotIn("Traceback", result.stderr)

    def test_lab_gate_syncs_integration_tests_and_their_release_fixture(self):
        source = (Path(__file__).parent / "lab_sync_build.py").read_text(encoding="utf-8")
        self.assertIn('"tests"', source)
        self.assertIn('"release", "reality-tls", "server-reality.conf"', source)
        self.assertIn('"/opt/release/reality-tls/server-reality.conf"', source)

    def test_native_client_recipes_do_not_enable_the_server_stack(self):
        recipes = [
            Path(desktop.__file__),
            Path(__file__).parent / "build_android_so_11.py",
            Path(__file__).parent / "build_so_aes.py",
            Path(__file__).parent.parent / "qeli-mac" / "build_dylib.sh",
        ]
        for recipe in recipes:
            source = recipe.read_text(encoding="utf-8")
            self.assertIn(
                "--no-default-features",
                source,
                f"{recipe.name} must build only the shared client transport",
            )

    def test_keenetic_recipes_resolve_the_current_checkout(self):
        for name in ("build_keenetic.py", "keenetic_verify.py"):
            source = (Path(__file__).parent / name).read_text(encoding="utf-8")
            self.assertIn("Path(__file__).resolve().parents[1]", source, name)
            self.assertNotIn("C:" + "\\Users\\" + "litvi", source, name)


    def test_router_recipes_skip_unused_ffi_crate_types_and_fail_closed(self):
        root = Path(__file__).resolve().parents[1]
        recipes = (
            root / "scripts/build_keenetic.py",
            root / "qeli-openwrt/build/build_openwrt.py",
        )
        for recipe in recipes:
            source = recipe.read_text(encoding="utf-8")
            self.assertIn("restrict_crate_types(c, REMOTE_ROOT)",source,recipe.name)
            self.assertIn("create_router_checkout(c,",source,recipe.name)
            self.assertNotIn("restore_router_manifest",source,recipe.name)
            self.assertNotIn('REMOTE_ROOT = "/opt/qeli-src"',source,recipe.name)
            self.assertIn("pull_router_artifact",source,recipe.name)
            self.assertIn("raise SystemExit(1)", source, recipe.name)
            self.assertIn("ensure_router_toolchain(c, selected)", source, recipe.name)
            self.assertIn("router_build_command(REMOTE_ROOT,", source, recipe.name)
            self.assertNotIn("cargo +nightly zigbuild", source, recipe.name)
        policy = (root / "scripts/router_toolchain.py").read_text(encoding="utf-8")
        self.assertIn('ROUTER_NIGHTLY = "nightly-2026-06-10"', policy)
        self.assertIn("DEFAULT_RUST_TOOLCHAIN", policy)
        self.assertIn("DEFAULT_ZIG_VERSION", policy)
        self.assertIn("DEFAULT_CARGO_ZIGBUILD_VERSION", policy)

        ci = (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        attest = (root / ".github/workflows/release-attest.yml").read_text(encoding="utf-8")
        for workflow in (ci, attest):
            self.assertIn(
                "cargo install cargo-zigbuild --version 0.23.0 --locked", workflow
            )
            self.assertNotIn("run: cargo install cargo-zigbuild --locked", workflow)
        self.assertIn('crate-type = ["rlib"]', ci)

        router_ci = ci.split("  keenetic-cross:", 1)[1].split("  fuzz-smoke:", 1)[0]
        self.assertEqual(router_ci.count("toolchain: 1.97.0"), 3)
        self.assertEqual(router_ci.count("toolchain: nightly-2026-06-10"), 1)
        for target in ("aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl",
                       "armv7-unknown-linux-musleabihf", "mipsel-unknown-linux-musl"):
            self.assertIn("target: " + target, router_ci)
        self.assertNotIn("toolchain: stable", router_ci)
        self.assertNotIn("toolchain: nightly\n", router_ci)
        self.assertEqual(router_ci.count("zigbuild --locked --jobs 1"), 2)
        self.assertIn("unset CARGO_ENCODED_RUSTFLAGS RUSTC CARGO_BUILD_RUSTC CARGO_BUILD_RUSTFLAGS", router_ci)
        self.assertIn("RUSTC_WRAPPER='' RUSTC_WORKSPACE_WRAPPER='' CARGO_INCREMENTAL=0", router_ci)
        self.assertIn("validate_router_elf(data, target)", router_ci)

    def test_retired_root_ssh_scenarios_exit_before_network_or_mutation(self):
        root = Path(__file__).parent.parent
        retired = [
            "scripts/add-dpd-config.py",
            "scripts/add-hash-command.py",
            "scripts/add-hash-command-v2.py",
            "scripts/capture-handshake.py",
            "scripts/create-multi-interface-config.py",
            "scripts/create-multi-interface-server.py",
            "scripts/deploy-and-build.py",
            "scripts/deploy-and-build-final.py",
            "scripts/deploy_audit_fixes.py",
            "scripts/deploy_prod_0712.py",
            "scripts/deploy_prod_073.py",
            "scripts/deploy_prod_dev0711.py",
            "scripts/deploy_to_server.py",
            "scripts/generate-hash.py",
            "scripts/generate-hash-v2.py",
            "scripts/gen_reality_link.py",
            "scripts/gen_share_link.py",
            "scripts/gen-hash-rust.py",
            "scripts/implement-dpd-client.py",
            "scripts/implement-dpd-server.py",
            "scripts/install-argon2.py",
            "scripts/rebuild-and-test.py",
            "scripts/rebuild-both.py",
            "scripts/setup-client.py",
            "scripts/setup_reality_tls.py",
            "scripts/setup-multi-interface.py",
            "scripts/sync-config-and-rebuild.py",
            "scripts/update-client-binary.py",
            "scripts/update-server-dpd-config.py",
            "scripts/verify-dpd-file.py",
            "scripts/finish_deploy.py",
        ]
        retired += [
            str(path.relative_to(root)).replace("\\", "/")
            for path in (root / "test").iterdir()
            if path.suffix == ".py"
        ]
        for relative in retired:
            source = (root / relative).read_text(encoding="utf-8")
            guard = source.find("raise SystemExit")
            dangerous = min(
                (pos for marker in ("paramiko", "ssh.connect", "exec_command", "subprocess")
                 if (pos := source.find(marker)) >= 0),
                default=len(source),
            )
            self.assertGreaterEqual(guard, 0, f"{relative} has no retirement guard")
            self.assertLess(guard, dangerous, f"{relative} can act before its retirement guard")
            statements = ast.parse(source).body
            self.assertIsInstance(statements[-1], ast.Raise, f"{relative} retains a dead legacy body")
            for statement in statements[:-1]:
                documentation = (isinstance(statement, ast.Expr)
                                 and isinstance(statement.value, ast.Constant)
                                 and isinstance(statement.value.value, str))
                annotations = (isinstance(statement, ast.ImportFrom)
                               and statement.module == "__future__"
                               and all(alias.name == "annotations" for alias in statement.names))
                self.assertTrue(documentation or annotations, f"{relative} is not a refusal-only stub")

        for path in (root / "test").glob("*.sh"):
            source = path.read_text(encoding="utf-8")
            self.assertIn("RETIRED:", source, path.name)
            dangerous = min(
                (pos for marker in ("ssh ", "scp ", "systemctl")
                 if (pos := source.find(marker)) >= 0),
                default=len(source),
            )
            self.assertLess(source.find("exit 1"), dangerous, path.name)
            self.assertEqual(source.strip().splitlines()[-1], "exit 1", f"{path.name} retains dead code")
            self.assertEqual(len(source.strip().splitlines()), 3, f"{path.name} is not a refusal-only stub")

    def test_tracked_python_scenarios_never_silently_trust_a_new_ssh_host(self):
        root = Path(__file__).resolve().parents[1]
        tracked = subprocess.run(
            [
                "git",
                "-c",
                f"safe.directory={root.as_posix()}",
                "ls-files",
                "scripts/*.py",
                "scripts/**/*.py",
            ],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        for relative in tracked:
            path = root / relative
            if path.resolve() == Path(__file__).resolve():
                continue  # assertions below name the forbidden policy but never execute SSH
            if path.name == "ssh_hostkey.py":
                continue  # the one explicit QELI_LAB_TRUST_NEW_HOST opt-in lives here
            source = path.read_text(encoding="utf-8")
            self.assertNotIn("AutoAddPolicy", source, str(path))


if __name__ == "__main__":
    unittest.main()
