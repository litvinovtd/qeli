namespace Qeli.Shared.Model;

/// <summary>Profile identity and form conversions shared by WPF and Avalonia.</summary>
public static class DesktopProfileEditor
{
    // Never use an ambiguous legacy label, or substitute another account for a missing ID.
    public static VpnConfig? Resolve(IReadOnlyList<VpnConfig> profiles, string? saved)
    {
        if (string.IsNullOrWhiteSpace(saved)) return null;
        var exact = profiles.FirstOrDefault(p => p.Id == saved);
        if (exact != null || Guid.TryParse(saved, out _)) return exact;
        var matches = profiles.Where(p => p.DisplayName == saved || p.Name == saved || p.ServerAddress == saved)
            .Take(2).ToList();
        return matches.Count == 1 ? matches[0] : null;
    }

    public static VpnConfig ParseEdit(VpnConfig? original, string text)
    {
        var parsed = VpnConfig.Parse(text);
        if (original != null) parsed.Id = original.Id;
        return parsed;
    }

    public static List<string> ParseApplications(string? text) =>
        (text ?? "").Split([',', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.Ordinal).ToList();

    public static string? ReadPublicKey(string? text)
    {
        var key = text?.Trim();
        if (string.IsNullOrEmpty(key)) return null;
        if (key.Length != 64 || !key.All(Uri.IsHexDigit))
            throw new ArgumentException(Loc.T("InvalidProfileKey"));
        return key.ToLowerInvariant();
    }

    public static (string proto, string mode, string front, bool quic) Transport(VpnConfig? original, string? id)
    {
        // Some portable combinations have no dedicated UI entry.
        if (original != null && id == PresetIdOf(original))
            return (original.Protocol, original.WireMode, original.ObfsFronting, original.QuicEnabled);
        return PresetParams(id);
    }

    /// <summary>Map a preset id (the ModeBox tag) to (protocol, wire mode, obfs fronting, QUIC).</summary>
    public static (string proto, string mode, string front, bool quic) PresetParams(string? id) => id switch
    {
        "obfs-ws" => ("tcp", "obfs", "websocket", false),
        "obfs-none" => ("tcp", "obfs", "none", false),
        "udp" => ("udp", "fake-tls", "websocket", false),
        "udp-quic" => ("udp", "fake-tls", "websocket", true),
        "udp-obfs-quic" => ("udp", "obfs", "websocket", true),
        "udp-obfs" => ("udp", "obfs", "websocket", false),
        "reality-tls" => ("tcp", "reality-tls", "websocket", false),
        "plain" => ("tcp", "plain", "websocket", false),   // no obfuscation, TCP only
        _ => ("tcp", "fake-tls", "websocket", false), // "faketls"
    };

    /// <summary>Pick the preset id that best represents an existing config (inverse of PresetParams).</summary>
    public static string PresetIdOf(VpnConfig c)
    {
        string mode = c.WireMode.ToLowerInvariant();
        bool udp = c.Protocol.Equals("udp", StringComparison.OrdinalIgnoreCase);
        if (mode == "reality-tls") return "reality-tls";
        if (mode == "plain") return "plain";
        if (udp)
        {
            if (mode == "obfs") return c.QuicEnabled ? "udp-obfs-quic" : "udp-obfs";
            return c.QuicEnabled ? "udp-quic" : "udp";
        }
        if (mode == "obfs")
            return c.ObfsFronting.Equals("none", StringComparison.OrdinalIgnoreCase) ? "obfs-none" : "obfs-ws";
        return "faketls";
    }

}
