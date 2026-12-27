using System.Windows;
using System.Windows.Controls;
using QeliWin.Model;
using Qeli.Shared;
using Qeli.Shared.Model;
using QeliWin.Vpn;

namespace QeliWin;

/// <summary>
/// Form-based profile editor: exposes only the fields a user can sensibly set, via
/// dropdowns/inputs, and builds a <see cref="VpnConfig"/> from them (the server pushes
/// the rest). Use <see cref="Show"/>; returns the config or null on cancel.
/// </summary>
public partial class ConfigEditorWindow : Window
{
    private VpnConfig? _result;
    // A form save overlays the latest parsed profile, preserving its identity
    // and settings without a dedicated control. Null for a new profile.
    private VpnConfig? _base;
    private List<string> _apps = new();

    public ConfigEditorWindow(Window? owner, VpnConfig? existing)
    {
        InitializeComponent();
        if (owner != null)
        {
            Owner = owner;
            Icon = owner.Icon;
        }
        _base = existing;
        PeerOptionsPanel.Visibility = ConfigCore.SupportsField("peer_direct") ? Visibility.Visible : Visibility.Collapsed;
        PeerDirectIdleBox.Visibility = ConfigCore.SupportsField("peer_direct_idle") ? Visibility.Visible : Visibility.Collapsed;
        ReadPeerSettings(existing);
        EditorGeometry.Attach(this, "form");

        if (existing == null)
        {
            HeaderText.Text = Loc.T("NewProfileTitle");
            SelectByTag(ModeBox, "faketls");
            SelectByTag(RoutingBox, "full-tunnel");
            SelectByTag(Ipv6PolicyBox, "auto");
            SelectByTag(RoamingPolicyBox, "auto");
            SelectByTag(AppsModeBox, "all");
            SelectByTag(DnsModeBox, "tunnel");
            SelectByTag(ReconnectRetriesBox, "-1");
            SelectByTag(PaddingBox, "0,255");
            SelectByTag(HeartbeatBox, "15000,2000");
            SniBox.Text = "www.microsoft.com";
            MtuBox.Text = "0";
            DnsBox.Text = "";
            PortBox.Text = "443";
            TimeoutBox.Text = "30";
            ReconnectBox.IsChecked = true;
            PersistTunBox.IsChecked = false;
            MtuProbeBox.IsChecked = true;
            UdpPayloadSizeBox.Text = "0";
            KillSwitchBox.IsChecked = false;
            AllowIpv4LeakBox.IsChecked = false;
            AllowIpv6LeakBox.IsChecked = false;
        }
        else
        {
            HeaderText.Text = Loc.T("EditProfileTitle");
            NameBox.Text = existing.Name ?? "";
            AddrBox.Text = existing.ServerAddress;
            PortBox.Text = existing.Port.ToString();
            SelectByTag(ModeBox, DesktopProfileEditor.PresetIdOf(existing));
            SelectByTag(Ipv6PolicyBox, existing.Ipv6Policy);
            SelectByTag(RoamingPolicyBox, existing.RoamingPolicy);
            SelectByTag(RoutingBox, existing.IsFullTunnel ? "full-tunnel" : "split-tunnel");
            SelectByTag(AppsModeBox, NormalizeAppsMode(existing.AppsMode));
            SelectByTag(DnsModeBox, NormalizeDnsMode(existing.DnsMode));
            SelectRetryCount(existing.ReconnectMaxRetries);
            SelectPadding(existing);
            SelectHeartbeat(existing);
            SniBox.Text = existing.Sni ?? "";
            ObfsKeyBox.Text = existing.ObfsKey;
            RealityIdBox.Text = existing.RealityShortId ?? "";
            UserBox.Text = existing.Username;
            PassBox.Password = existing.Password;
            KeyBox.Text = existing.ServerPublicKeyHex ?? "";
            MtuBox.Text = existing.Mtu.ToString();  // 0 = auto
            DnsBox.Text = string.Join(", ", existing.DnsServers);
            LocalBox.IsChecked = existing.RouteLocalNetworks;
            PullRoutesBox.IsChecked = existing.PullRoutes;
            DisableSharingBox.IsChecked = existing.WindowsDisableSharing;
            PersistentAdapterBox.IsChecked = existing.WindowsPersistentAdapter;
            TimeoutBox.Text = existing.ConnectionTimeoutSecs.ToString();
            ReconnectBox.IsChecked = existing.ReconnectEnabled;
            PersistTunBox.IsChecked = existing.PersistTun;
            MtuProbeBox.IsChecked = existing.MtuProbe;
            UdpPayloadSizeBox.Text = existing.UdpPayloadSize.ToString();
            AllowIpv4LeakBox.IsChecked = existing.AllowIpv4Leak;
            AllowIpv6LeakBox.IsChecked = existing.AllowIpv6Leak;
            KillSwitchBox.IsChecked = existing.KillSwitch;
            _apps = existing.Apps.ToList();
        }

        UpdateConditionalFields();
        UpdateAppsUi();
        UpdateReconnectUi();
        UpdateDnsUi();
        UpdateRoutingUi();
    }

    public static VpnConfig? Show(Window owner, VpnConfig? existing)
    {
        var w = new ConfigEditorWindow(owner, existing);
        return w.ShowDialog() == true ? w._result : null;
    }

    private void OnModeChanged(object sender, SelectionChangedEventArgs e) => UpdateConditionalFields();

    private void OnAppsModeChanged(object sender, SelectionChangedEventArgs e) => UpdateAppsUi();

    private void OnReconnectChanged(object sender, RoutedEventArgs e) => UpdateReconnectUi();

    private void OnDnsModeChanged(object sender, SelectionChangedEventArgs e) => UpdateDnsUi();

    private void OnRoutingChanged(object sender, SelectionChangedEventArgs e) => UpdateRoutingUi();

    private void UpdateReconnectUi()
    {
        if (ReconnectPanel == null) return;
        bool enabled = ReconnectBox.IsChecked == true;
        ReconnectPanel.IsEnabled = enabled;
        ReconnectPanel.Opacity = enabled ? 1.0 : 0.45;
    }

    private void UpdateDnsUi()
    {
        if (DnsServersPanel == null) return;
        bool enabled = TagOf(DnsModeBox) == "tunnel";
        DnsServersPanel.IsEnabled = enabled;
        DnsServersPanel.Opacity = enabled ? 1.0 : 0.45;
    }

    private void UpdateRoutingUi()
    {
        if (KillSwitchBox == null || FamilyLeakPanel == null) return;
        bool enabled = TagOf(RoutingBox) == "full-tunnel";
        KillSwitchBox.IsEnabled = enabled;
        KillSwitchBox.Opacity = enabled ? 1.0 : 0.45;
        FamilyLeakPanel.IsEnabled = enabled;
        FamilyLeakPanel.Opacity = enabled ? 1.0 : 0.45;
    }

    private void UpdateAppsUi()
    {
        if (AppsPickBtn == null) return;
        string mode = TagOf(AppsModeBox) ?? "all";
        bool enabled = mode is "include" or "exclude";
        AppsPickBtn.IsEnabled = enabled;
        AppsPickBtn.Opacity = enabled ? 1.0 : 0.45;
        AppsCountText.Text = enabled ? Loc.F("AppsPicked", _apps.Count) : "";
        if (DisableSharingBox != null) DisableSharingBox.IsEnabled = !enabled;
        if(PersistentAdapterBox!=null) {
            string policy=AppSettings.Current.PersistentAdapterMode;
            PersistentAdapterBox.IsEnabled=policy==WindowsAdapterPolicy.Profiles;
            PersistentAdapterPolicyHint.Visibility=policy==WindowsAdapterPolicy.Profiles?Visibility.Collapsed:Visibility.Visible;
            PersistentAdapterPolicyHint.Text=Loc.T(policy==WindowsAdapterPolicy.Global?"PersistentAdapterProfileGlobal":"PersistentAdapterProfileOff");
        }
    }

    private void OnPickApps(object sender, RoutedEventArgs e)
    {
        var picked = AppPickerWindow.Show(this, _apps);
        if (picked == null) return;
        _apps = picked;
        UpdateAppsUi();
    }

    private static string NormalizeAppsMode(string mode) =>
        mode.Equals("include", StringComparison.OrdinalIgnoreCase) ? "include"
        : mode.Equals("exclude", StringComparison.OrdinalIgnoreCase) ? "exclude"
        : "all";

    private void UpdateConditionalFields()
    {
        if (ObfsKeyPanel == null) return; // during InitializeComponent
        var (proto, mode, front, _) = DesktopProfileEditor.PresetParams(TagOf(ModeBox));
        SetPanel(ObfsKeyPanel, mode == "obfs");
        SetPanel(RealityIdPanel, mode is "fake-tls" or "reality-tls");
        bool webSocketHost = proto == "tcp" && mode == "obfs" && front == "websocket";
        SetPanel(SniPanel, mode is "fake-tls" or "reality-tls" || webSocketHost);
        SniLabel.Text = Loc.T(webSocketHost ? "FieldHttpHost" : "FieldSni");
    }

    private static void SetPanel(UIElement panel, bool on)
    {
        panel.IsEnabled = on;
        panel.Opacity = on ? 1.0 : 0.45;
        panel.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnCancel(object sender, RoutedEventArgs e) => DialogResult = false;

    private void OnSave(object sender, RoutedEventArgs e)
    {
        if (AddrBox.Text.Trim().Length == 0) { Warn(Loc.T("NeedServer")); return; }
        if (!int.TryParse(PortBox.Text.Trim(), out int port) || port is < 1 or > 65535)
        { Warn(Loc.T("BadPort")); return; }
        if (!long.TryParse(TimeoutBox.Text.Trim(), out long timeout) || timeout is < 1 or > 300)
        { Warn(Loc.T("BadTimeout")); return; }
        if (!TryParseMtu(MtuBox.Text, out _)) { Warn(Loc.T("BadMtu")); return; }
        if (!int.TryParse(UdpPayloadSizeBox.Text.Trim(), out int udpSize) || (udpSize != 0 && udpSize is < 548 or > 65507))
        { Warn(Loc.T("BadUdpPayloadSize")); return; }
        if (UserBox.Text.Trim().Length == 0) { Warn(Loc.T("NeedLogin")); return; }
        if ((TagOf(AppsModeBox) is "include" or "exclude") && _apps.Count == 0)
        { Warn(Loc.T("NeedApps")); return; }
        if(AppSettings.Current.PersistentAdapterMode==WindowsAdapterPolicy.Profiles
            && PersistentAdapterBox.IsChecked==true && (TagOf(AppsModeBox) is "include" or "exclude"))
        { Warn(Loc.T("PersistentAdapterIncompatible"));return; }
        if (TagOf(RoamingPolicyBox) == "required" && _base is { } baseConfig
            && (!string.IsNullOrWhiteSpace(baseConfig.LocalAddress) || baseConfig.LocalPort != 0))
        {
            Warn(Loc.T("RoamingRequiredPinned")); return;
        }

        try
        {
            var candidate = BuildFromForm();
            candidate.Validate();
            _result = candidate;
        }
        catch (Exception error)
        {
            Warn(error.Message);
            return;
        }
        DialogResult = true;
    }

    private void ReadPeerSettings(VpnConfig? config)
    {
        PeerDirectBox.IsChecked = config?.PeerDirectEnabled ?? false;
        PeerDirectIdleBox.IsChecked = config?.PeerDirectIdleEnabled ?? false;
    }

    internal static void RunPeerSettingsSelfTest(Action<string, bool> check)
    {
        var editor = new ConfigEditorWindow(null, null);
        check("Direct Peer: stock core exposes both profile switches",
            editor.PeerOptionsPanel.Visibility == Visibility.Visible
            && editor.PeerDirectIdleBox.Visibility == Visibility.Visible);
        check("Direct Peer: a new profile starts with both switches off",
            editor.PeerDirectBox.IsChecked == false && editor.PeerDirectIdleBox.IsChecked == false
            && !editor.PeerDirectIdleBox.IsEnabled);

        editor.AddrBox.Text = "fixture.invalid";
        editor.UserBox.Text = "alice";
        editor.PassBox.Password = "fixture";
        editor.KeyBox.Text = new string('a', 64);
        editor.KillSwitchBox.IsChecked = true;
        editor.PeerDirectBox.IsChecked = true;
        check("Direct Peer: idle renewal becomes editable", editor.PeerDirectIdleBox.IsEnabled);
        editor.PeerDirectIdleBox.IsChecked = true;
        var enabled = VpnConfig.FromIni(editor.BuildFromForm().ToIni());
        check("Direct Peer: both switches and kill switch round-trip together",
            enabled.PeerDirectEnabled && enabled.PeerDirectIdleEnabled && enabled.KillSwitch);

        var reopened = new ConfigEditorWindow(null, enabled);
        check("Direct Peer: editing a saved profile restores both switches",
            reopened.PeerDirectBox.IsChecked == true && reopened.PeerDirectIdleBox.IsChecked == true);
        reopened.PeerDirectBox.IsChecked = false;
        var disabled = VpnConfig.FromIni(reopened.BuildFromForm().ToIni());
        check("Direct Peer: disabling direct connections preserves the idle preference",
            !reopened.PeerDirectIdleBox.IsEnabled && !disabled.PeerDirectEnabled
            && disabled.PeerDirectIdleEnabled && disabled.KillSwitch);
        reopened.Close();
        editor.Close();
    }

    private VpnConfig BuildFromForm()
    {
        var addr = AddrBox.Text.Trim();
        if (!int.TryParse(PortBox.Text.Trim(), out int port) || port is < 1 or > 65535) port = 443;
        // 0/"auto"/blank/unparseable => 0 (auto: probe/adopt server-pushed MTU).
        int mtu = TryParseMtu(MtuBox.Text, out int parsedMtu) ? parsedMtu : 0;
        var (proto, mode, front, quic) = DesktopProfileEditor.Transport(_base, TagOf(ModeBox));
        string routing = TagOf(RoutingBox) ?? "full-tunnel";
        string sni = SniBox.Text.Trim();
        string? key = DesktopProfileEditor.ReadPublicKey(KeyBox.Text);
        var dns = DnsBox.Text
            .Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();
        var (padEnabled, padMin, padMax) = ParsePadding(TagOf(PaddingBox));
        var (hbEnabled, hbInterval, hbJitter) = ParseHeartbeat(TagOf(HeartbeatBox));
        long timeout = long.TryParse(TimeoutBox.Text.Trim(), out var timeoutValue)
            ? Math.Clamp(timeoutValue, 1, 300) : 30;
        int reconnectRetries = int.TryParse(TagOf(ReconnectRetriesBox), out var retries)
            ? retries : -1;

        // Start from _base (the profile being edited / last manually-parsed config) so
        // every field with no form control survives the Save; override only what the form
        // owns. For a brand-new profile _base is null → defaults apply (issue #69).
        var basis = _base ?? new VpnConfig();
        return basis.WithEditorFields(
            name: NameBox.Text.Trim().Length > 0 ? NameBox.Text.Trim() : (addr.Length > 0 ? addr : "profile"),
            serverAddress: addr,
            port: port,
            protocol: proto,
            wireMode: mode,
            obfsKey: mode == "obfs" ? ObfsKeyBox.Text.Trim() : "",
            obfsFronting: front,
            realityShortId: mode is "fake-tls" or "reality-tls" ? RealityIdBox.Text?.Trim() : null,
            sni: sni.Length > 0 ? sni : null,
            quicEnabled: quic,
            username: UserBox.Text.Trim(),
            password: PassBox.Password,
            serverPublicKeyHex: key,
            routingMode: routing,
            addDefaultGateway: routing == "full-tunnel",
            routeLocalNetworks: LocalBox.IsChecked == true,
            pullRoutes: PullRoutesBox.IsChecked == true,
            peerDirect: PeerOptionsPanel.Visibility == Visibility.Visible && (PeerDirectBox.IsChecked == true) != basis.PeerDirectEnabled
                ? PeerDirectBox.IsChecked == true : null,
            peerDirectIdle: PeerDirectIdleBox.Visibility == Visibility.Visible && (PeerDirectIdleBox.IsChecked == true) != basis.PeerDirectIdleEnabled
                ? PeerDirectIdleBox.IsChecked == true : null,
            windowsDisableSharing: DisableSharingBox.IsChecked == true,
            windowsPersistentAdapter: PersistentAdapterBox.IsChecked == true,
            mtu: mtu,
            dnsServers: dns,
            paddingEnabled: padEnabled,
            paddingMin: padMin,
            paddingMax: padMax,
            heartbeatEnabled: hbEnabled,
            heartbeatIntervalMs: hbInterval,
            heartbeatJitterMs: hbJitter,
            appsMode: TagOf(AppsModeBox) ?? "all",
            apps: _apps.ToList(),
            connectionTimeoutSecs: timeout,
            reconnectEnabled: ReconnectBox.IsChecked == true,
            reconnectMaxRetries: reconnectRetries,
            persistTun: PersistTunBox.IsChecked == true,
            mtuProbe: MtuProbeBox.IsChecked == true,
            udpPayloadSize: int.TryParse(UdpPayloadSizeBox.Text.Trim(), out int udpSize) ? udpSize : 0,
            killSwitch: KillSwitchBox.IsChecked == true,
            dnsMode: TagOf(DnsModeBox) ?? "tunnel",
            ipv6Policy: TagOf(Ipv6PolicyBox) ?? "auto",
            roamingPolicy: TagOf(RoamingPolicyBox) ?? "auto",
            allowIpv4Leak: AllowIpv4LeakBox.IsChecked == true,
            allowIpv6Leak: AllowIpv6LeakBox.IsChecked == true);
    }

    // ── manual text editing of the config (INI / qeli://) ─────────────────────────
    private void OnManualEdit(object sender, RoutedEventArgs e)
    {
        string text;
        try { text = BuildFromForm().ToIni(); }
        catch (Exception error) { Warn(error.Message); return; }
        var edited = InputDialog.Show(this, Loc.T("ManualEdit"), Loc.T("ManualEditPrompt"), text, multiline: true, geometryKey: "ini");
        if (string.IsNullOrWhiteSpace(edited)) return;

        VpnConfig parsed;
        try
        {
            parsed = DesktopProfileEditor.ParseEdit(_base, edited);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, Loc.F("ImportError", ex.Message), Loc.T("Profile"),
                MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        // Keep the original Id and any non-form fields from the edited INI.
        _base = parsed;
        ReadPeerSettings(parsed);

        // Reflect the parsed config back into the form. Every form-owned field must be
        // reflected — BuildFromForm reads the form controls, so a field left stale here
        // would clobber the manual edit on Save (Mtu/Dns/Routing/Padding/Heartbeat).
        NameBox.Text = parsed.Name ?? "";
        AddrBox.Text = parsed.ServerAddress;
        PortBox.Text = parsed.Port.ToString();
        SelectByTag(ModeBox, DesktopProfileEditor.PresetIdOf(parsed));
        SelectByTag(RoutingBox, parsed.IsFullTunnel ? "full-tunnel" : "split-tunnel");
        SelectByTag(AppsModeBox, NormalizeAppsMode(parsed.AppsMode));
        SelectByTag(Ipv6PolicyBox, parsed.Ipv6Policy);
        SelectByTag(RoamingPolicyBox, parsed.RoamingPolicy);
        SelectByTag(DnsModeBox, NormalizeDnsMode(parsed.DnsMode));
        SelectRetryCount(parsed.ReconnectMaxRetries);
        SelectPadding(parsed);
        SelectHeartbeat(parsed);
        SniBox.Text = parsed.Sni ?? "";
        ObfsKeyBox.Text = parsed.ObfsKey;
        RealityIdBox.Text = parsed.RealityShortId ?? "";
        UserBox.Text = parsed.Username;
        PassBox.Password = parsed.Password;
        KeyBox.Text = parsed.ServerPublicKeyHex ?? "";
        MtuBox.Text = parsed.Mtu.ToString();  // 0 = auto
        DnsBox.Text = string.Join(", ", parsed.DnsServers);
        LocalBox.IsChecked = parsed.RouteLocalNetworks;
        PullRoutesBox.IsChecked = parsed.PullRoutes;
        DisableSharingBox.IsChecked = parsed.WindowsDisableSharing;
        PersistentAdapterBox.IsChecked = parsed.WindowsPersistentAdapter;
        TimeoutBox.Text = parsed.ConnectionTimeoutSecs.ToString();
        ReconnectBox.IsChecked = parsed.ReconnectEnabled;
        PersistTunBox.IsChecked = parsed.PersistTun;
        MtuProbeBox.IsChecked = parsed.MtuProbe;
        UdpPayloadSizeBox.Text = parsed.UdpPayloadSize.ToString();
        KillSwitchBox.IsChecked = parsed.KillSwitch;
        _apps = parsed.Apps.ToList();
        AllowIpv4LeakBox.IsChecked = parsed.AllowIpv4Leak;
        AllowIpv6LeakBox.IsChecked = parsed.AllowIpv6Leak;
        UpdateConditionalFields();
        UpdateAppsUi();
        UpdateReconnectUi();
        UpdateDnsUi();
        UpdateRoutingUi();
    }

    private void Warn(string msg) =>
        MessageBox.Show(this, msg, Loc.T("Profile"), MessageBoxButton.OK, MessageBoxImage.Warning);

    private static void SelectByTag(ComboBox box, string tag)
    {
        foreach (var obj in box.Items)
            if (obj is ComboBoxItem item && (item.Tag as string) == tag)
            { box.SelectedItem = item; return; }
        if (box.Items.Count > 0) box.SelectedIndex = 0;
    }

    private static string? TagOf(ComboBox box) => (box.SelectedItem as ComboBoxItem)?.Tag as string;

    private static string NormalizeDnsMode(string mode) => mode.ToLowerInvariant() switch
    {
        "off" => "off",
        "system" => "system",
        _ => "tunnel",
    };

    private void SelectRetryCount(int retries)
    {
        string tag = retries.ToString();
        if (!HasTag(ReconnectRetriesBox, tag))
            ReconnectRetriesBox.Items.Add(new ComboBoxItem
            {
                Content = Loc.F("RetriesCustom", retries),
                Tag = tag,
            });
        SelectByTag(ReconnectRetriesBox, tag);
    }

    private static bool TryParseMtu(string text, out int mtu)
    {
        text = text.Trim();
        if (text.Length == 0 || text.Equals("auto", StringComparison.OrdinalIgnoreCase))
        { mtu = 0; return true; }
        return int.TryParse(text, out mtu) && (mtu == 0 || mtu is >= 576 and <= 16602);
    }

    private void SelectPadding(VpnConfig c)
    {
        SelectPairOrAddCustom(
            PaddingBox,
            c.PaddingEnabled,
            c.PaddingMin,
            c.PaddingMax,
            $"{Loc.T("Custom")}: {c.PaddingMin}–{c.PaddingMax} bytes");
    }

    private void SelectHeartbeat(VpnConfig c)
    {
        SelectPairOrAddCustom(
            HeartbeatBox,
            c.HeartbeatEnabled,
            c.HeartbeatIntervalMs,
            c.HeartbeatJitterMs,
            $"{Loc.T("Custom")}: {c.HeartbeatIntervalMs} ms / jitter {c.HeartbeatJitterMs} ms");
    }

    private static bool HasTag(ComboBox box, string tag) =>
        box.Items.OfType<ComboBoxItem>().Any(item => (item.Tag as string) == tag);

    private static void SelectPairOrAddCustom(
        ComboBox box,
        bool enabled,
        long first,
        long second,
        string customLabel)
    {
        var choice = PairPresetSelection.Resolve(
            enabled,
            first,
            second,
            box.Items.OfType<ComboBoxItem>().Select(item => item.Tag as string));
        if (choice.IsCustom)
            box.Items.Add(new ComboBoxItem { Content = customLabel, Tag = choice.Tag });
        SelectByTag(box, choice.Tag);
    }

    private static (bool, int, int) ParsePadding(string? tag)
    {
        if (string.IsNullOrEmpty(tag) || tag == "off") return (false, 0, 0);
        var p = tag.Split(',');
        return (true, int.Parse(p[0]), int.Parse(p[1]));
    }

    private static (bool, long, long) ParseHeartbeat(string? tag)
    {
        if (string.IsNullOrEmpty(tag) || tag == "off") return (false, 15000, 2000);
        var p = tag.Split(',');
        return (true, long.Parse(p[0]), long.Parse(p[1]));
    }
}
