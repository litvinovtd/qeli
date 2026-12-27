using Qeli.Shared.Model;

namespace Qeli.Conformance;

internal static class ProfileEditorConformance
{
    internal static void Run(Action<string, bool> check)
    {
        const string prefix = "[qeli]\nserver = example.com:443\nuser = demo\npass = demo\nbind_static = false\n";
        var first = VpnConfig.Parse(prefix);
        var second = VpnConfig.Parse(prefix);
        var edited = DesktopProfileEditor.ParseEdit(second, second.ToIni());
        VpnConfig[] profiles = [first, edited];
        check("manual INI retains profile identity", second.Id == edited.Id && edited.Id != first.Id);
        check("autostart resolves the exact account", DesktopProfileEditor.Resolve(profiles, second.Id) == edited);
        check("do not guess a missing or ambiguous account",
            DesktopProfileEditor.Resolve(profiles, "example.com") == null &&
            DesktopProfileEditor.Resolve(profiles, Guid.NewGuid().ToString("N")) == null);
        check("keep unambiguous legacy reference", DesktopProfileEditor.Resolve([first], "example.com") == first);
        check("portable apps retain spaces", DesktopProfileEditor.ParseApplications(
            @"C:\Program Files\Demo\app.exe, com.example.Demo").SequenceEqual(
                [@"C:\Program Files\Demo\app.exe", "com.example.Demo"]));

        const string tuning = "padding = false\npadding_min = 20\npadding_max = 60\nheartbeat = false\n" +
            "heartbeat_interval = 20000\nheartbeat_jitter = 3000\n[logging]\nlevel = debug\n";
        foreach (string transport in new[] {
            "proto = udp\nmode = obfs\nquic = true\nobfs_key = demo\n",
            "mode = fake-tls\nreality_sid = 1234\nkey = " + new string('a', 64) + "\n"
        })
        {
            var cfg = VpnConfig.Parse(prefix + transport + tuning);
            string tag = DesktopProfileEditor.PresetIdOf(cfg);
            var (proto, mode, front, quic) = DesktopProfileEditor.Transport(cfg, tag);
            var saved = cfg.WithEditorFields("renamed", cfg.ServerAddress, cfg.Port, proto, mode,
                cfg.ObfsKey, front, cfg.RealityShortId, cfg.Sni, quic, cfg.Username, cfg.Password,
                cfg.ServerPublicKeyHex, cfg.RoutingMode, cfg.AddDefaultGateway, cfg.RouteLocalNetworks,
                cfg.Mtu, cfg.DnsServers, false, 0, 0, false, 15000, 2000);
            var back = VpnConfig.Parse(saved.ToIni());
            check($"form preserves transport ({tag})", back.RealityShortId == cfg.RealityShortId
                && back.QuicEnabled == cfg.QuicEnabled && DesktopProfileEditor.PresetParams(tag).quic == quic);
            check($"form preserves disabled tuning and logging ({tag})", back.LoggingLevel == "debug"
                && back.PaddingMin == 20 && back.PaddingMax == 60 &&
                back.HeartbeatIntervalMs == 20000 && back.HeartbeatJitterMs == 3000);
        }

        bool rejected = false;
        try { DesktopProfileEditor.ReadPublicKey(new string('f', 64) + "x"); }
        catch (ArgumentException) { rejected = true; }
        check("invalid key is not silently stripped", rejected);
        rejected = false;
        try { VpnConfig.Parse(prefix + "mode = obfs\n"); }
        catch (ArgumentException) { rejected = true; }
        check("preflight rejects incomplete obfs profile", rejected);
    }
}
