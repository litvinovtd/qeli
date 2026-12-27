import XCTest
@testable import Qeli

final class VPNConfigTests: XCTestCase {
    func testINIRoundTripPreservesAndroidFields() throws {
        let source = """
        # Moscow
        [qeli]
        name = Moscow
        server = vpn.example.com:8443
        proto = udp
        user = alice
        pass = s3cret
        mode = obfs
        obfs_key = cover-key
        quic = true
        awg = true
        jc = 4
        jmin = 50
        jmax = 250
        gateway = false
        include = 10.20.0.0/16,192.0.2.0/24
        exclude = 192.168.0.0/16
        apps_mode = exclude
        apps = com.example.one,com.example.two
        """

        let first = try VPNConfig(parsing: source)
        let second = try VPNConfig(parsing: first.toINI(label: "Moscow"))

        XCTAssertEqual(first, second)
        XCTAssertTrue(second.quicEnabled)
        XCTAssertEqual(second.appsMode, "exclude")
        XCTAssertEqual(second.apps, ["com.example.one", "com.example.two"])
    }

    func testQeliLinkRoundTripAndUnicodeLabel() throws {
        var config = VPNConfig(serverAddress: "2001:db8::1", port: 443)
        config.username = "alice@example"
        config.password = "p@ss word"
        config.serverPublicKeyHex = String(repeating: "ab", count: 32)
        config.wireMode = "reality-tls"
        config.sni = "www.microsoft.com"
        config.realityShortID = "0123456789abcdef"
        config.mtu = 1320

        let link = try config.toQeliURI(label: "Телефон")
        let decoded = try VPNConfig(parsing: link)

        XCTAssertEqual(decoded.serverAddress, config.serverAddress)
        XCTAssertEqual(decoded.port, config.port)
        XCTAssertEqual(decoded.username, config.username)
        XCTAssertEqual(decoded.password, config.password)
        XCTAssertEqual(decoded.serverPublicKeyHex, config.serverPublicKeyHex)
        XCTAssertEqual(decoded.realityShortID, config.realityShortID)
        XCTAssertEqual(decoded.mtu, 1320)
        XCTAssertEqual(VPNConfig.label(fromQeliURI: link), "Телефон")
    }

    func testPasswordlessLinkImportsAsDraftButCannotBeShared() throws {
        let draft = try VPNConfig.fromQeliURI("qeli://u:@host:443")
        XCTAssertEqual(draft.password, "")
        XCTAssertThrowsError(try draft.toQeliURI())
    }

    func testRejectsInvalidPortAndMode() {
        XCTAssertThrowsError(try VPNConfig(parsing: "[qeli]\nserver = host:0"))
        XCTAssertThrowsError(try VPNConfig(parsing: "[qeli]\nserver = host:443\nmode = unknown"))
    }

    func testRequiredIPv6RejectsExplicitMTUBelow1280() throws {
        var required = VPNConfig(serverAddress: "vpn.example.com", port: 443)
        required.ipv6Policy = "required"
        required.mtu = 1200
        XCTAssertThrowsError(try required.validate())

        var automatic = required
        automatic.ipv6Policy = "auto"
        XCTAssertNoThrow(try automatic.validate())
    }

    func testIPv6INIEndpointIsBracketedAndRoundTrips() throws {
        let config = VPNConfig(serverAddress: "2001:db8::7", port: 8443)
        let ini = try config.toINI()
        XCTAssertTrue(ini.contains("server = [2001:db8::7]:8443"))
        let back = try VPNConfig(parsing: ini)
        XCTAssertEqual(back.serverAddress, "2001:db8::7")
        XCTAssertEqual(back.port, 8443)
    }

    func testUDPProbeEndpointOverridePreservesServerIdentity() throws {
        var config = VPNConfig(serverAddress: "vpn.example.com", port: 8443)
        config.protocolName = "udp"
        config.serverPublicKeyHex = String(repeating: "ab", count: 32)
        config.sni = "cover.example.com"
        config.serverAddress = "fd71:e100::1"

        let reparsed = try VPNConfig(parsing: config.toTransportCoreINI())
        XCTAssertEqual(reparsed.serverAddress, "fd71:e100::1")
        XCTAssertEqual(reparsed.port, 8443)
        XCTAssertEqual(reparsed.serverPublicKeyHex, config.serverPublicKeyHex)
        XCTAssertEqual(reparsed.sni, "cover.example.com")
        XCTAssertTrue(reparsed.isUDP)
    }

    func testRejectsBareOrMalformedIPv6Endpoint() {
        for endpoint in ["2001:db8::443", "[2001:db8:::1]:443", "[vpn.example.com]:443"] {
            XCTAssertThrowsError(try VPNConfig(parsing: "[qeli]\nserver = \(endpoint)"))
        }
        XCTAssertThrowsError(
            try VPNConfig(parsing: "qeli://u:p@2001:db8::443?proto=tcp&mode=fake-tls"))
    }

    func testRejectsQeliLinkNewlineInjection() {
        let malicious = "qeli://alice:p%0Aserver%20%3D%20evil.example:443@vpn.example.com:443?proto=tcp&mode=plain"
        XCTAssertThrowsError(try VPNConfig(parsing: malicious))
    }

    func testCanonicalNativeBoundaryPreservesSemanticsAndForeignKeys() throws {
        let source = """
        [qeli]
        server = vpn.example.com:443
        timeout = 47
        dns = 1.1.1.1
        dns_servers = 9.9.9.9
        padding_min = 7
        heartbeat_jitter = 2345
        shaping = true
        kill_switch = true
        local = 192.0.2.7
        lport = 34567
        name = portable-profile
        allow_unpinned_tofu = true
        """
        let config = try VPNConfig(parsing: source)
        XCTAssertEqual(config.dnsServers, ["9.9.9.9"], "canonical dns_servers wins")
        XCTAssertTrue(config.allowUnpinnedTofu)

        let portable = try config.toINI()
        let back = try VPNConfig(parsing: portable)
        for key in ["kill_switch", "local", "lport", "name"] {
            XCTAssertEqual(back.carriedKeys[key], config.carriedKeys[key])
        }
        XCTAssertFalse(portable.contains("gateway ="), "draft export preserves absence")
        XCTAssertTrue(portable.contains("dns_servers = 9.9.9.9"))
        XCTAssertFalse(portable.contains("padding ="), "defaults materialize only at runtime")
        XCTAssertTrue(portable.contains("allow_unpinned_tofu = true"))

        let native = try config.toTransportCoreINI()
        XCTAssertFalse(native.contains("kill_switch = true"))
        XCTAssertTrue(native.contains("gateway = true"))
        XCTAssertFalse(try VPNConfig(parsing: "[qeli]\nserver = vpn.example.com:443\n").allowUnpinnedTofu)
    }

    func testPortableEditsAndMinimalProbe() throws {
        let base = "[qeli]\nserver = [2001:db8::1]:443\nproto = udp\nuser = demo\npass = demo-pass\nbind_static = false\n"
        for spelling in ["true", "TRUE", "yes", "on", "1"] {
            let text = base + "peer_direct = \(spelling)\nroaming = required\n"
            let cfg = try VPNConfig(parsing: text)
            XCTAssertTrue(cfg.peerDirectEnabled)
            XCTAssertEqual(cfg.roamingPolicy, "required")
            let probe = try cfg.toTransportProbeINI()
            XCTAssertFalse(probe.contains("demo-pass"))
            XCTAssertTrue(probe.contains("2001:db8::1"))
            let updated = try ConfigCore.patchProfileValue(text, key: "roaming", value: "off")
            XCTAssertEqual(try VPNConfig(parsing: updated).roamingPolicy, "off")
        }
    }

    func testMobileProfileIdentityAndNameLimit() {
        XCTAssertTrue(ProfileLimits.fitsProfileName(String(repeating: "😀", count: 128)))
        XCTAssertFalse(ProfileLimits.fitsProfileName(String(repeating: "😀", count: 129)))
        let selected = UUID(), live = UUID()
        var snapshot = TunnelSnapshot()
        snapshot.profileID = live
        snapshot.phase = .connected
        XCTAssertEqual(snapshot.displayedProfileID(selected: selected), live)
        snapshot.phase = .disconnected
        XCTAssertEqual(snapshot.displayedProfileID(selected: selected), selected)
    }

    func testAppFilterSurvivesEditsWhileIOSReportsActualRoutes() throws {
        for mode in ["include", "exclude"] {
            let text = "[qeli]\nserver = example.com:443\ngateway = false\napps_mode = \(mode)\napps = com.example.app\n"
            let edited = try ConfigCore.patchProfileValue(text, key: "roaming", value: "off")
            let values = try ConfigCore.readProfileValues(edited)
            XCTAssertTrue(ProtectionSummary.requestsAppSelection(values["apps_mode"] as? String))
            let config = try VPNConfig(parsing: edited)
            XCTAssertEqual(config.apps, ["com.example.app"])
            XCTAssertEqual(config.appsMode, mode)
            let summary = ProtectionSummary(config: config)
            XCTAssertEqual(summary.scope, .splitRoutes)
            XCTAssertTrue(summary.warnings.contains(.perAppNotApplied))
            XCTAssertFalse(summary.carriesEverything)
        }
        XCTAssertFalse(ProtectionSummary.requestsAppSelection("all"))
        XCTAssertFalse(ProtectionSummary.requestsAppSelection(nil))
    }

    func testPortableBackupSelectsTheIntendedRowAfterRepairingDuplicateIDs() throws {
        let first = Profile(name: "first", configText: "first")
        let second = Profile(id: first.id, name: "second", configText: "second")
        let restored = try ProfileArchive.restoring([first, second], activeIndex: 1)
        XCTAssertEqual(restored.profiles[0].id, first.id)
        XCTAssertNotEqual(restored.profiles[1].id, first.id)
        XCTAssertEqual(restored.activeProfileID, restored.profiles[1].id)
        XCTAssertThrowsError(try ProfileArchive.restoring([first], activeIndex: 1))
        XCTAssertThrowsError(try ProfileArchive.restoring([], activeIndex: 0))
    }
}
