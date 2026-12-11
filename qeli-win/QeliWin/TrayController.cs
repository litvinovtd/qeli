using System.Drawing;
using System.Windows.Forms;
using QeliWin.Model;
using QeliWin.Vpn;
using Qeli.Shared;
using Qeli.Shared.Model;
using Qeli.Shared.Vpn;

namespace QeliWin;

/// <summary>
/// System-tray icon with a colored status indicator and a context menu to switch
/// profiles, connect/disconnect and show/exit. Backed by WinForms NotifyIcon
/// (hosted inside the WPF app — no separate message loop needed).
/// </summary>
public sealed class TrayController : IDisposable
{
    private readonly NotifyIcon _icon;
    private readonly ContextMenuStrip _menu;
    private readonly Dictionary<VpnStatus, Icon> _icons = new();

    private readonly Func<IReadOnlyList<VpnConfig>> _getProfiles;
    private readonly Func<VpnConfig?> _getActive;
    private readonly Action<VpnConfig> _onSelectProfile;
    private readonly Action _onToggleConnect;
    private readonly Action _onShowWindow;
    private readonly Action _onSettings;
    private readonly Action _onExit;
    private readonly Func<VpnStatus> _getStatus;
    private readonly Func<string?> _getTooltipProfile;
    private readonly Func<TrayMember[]> _peers;
    private readonly Action<TrayMember, TrayActionKind> _send;
    private readonly Func<bool> _localService;

    internal TrayController(
        Func<IReadOnlyList<VpnConfig>> getProfiles,
        Func<VpnConfig?> getActive,
        Action<VpnConfig> onSelectProfile,
        Action onToggleConnect,
        Action onShowWindow,
        Action onSettings,
        Action onExit,
        Func<VpnStatus> getStatus,
        Func<string?>? getTooltipProfile = null,
        Func<TrayMember[]>? peers = null,
        Action<TrayMember, TrayActionKind>? send = null,
        Func<bool>? localService = null)
    {
        _getProfiles = getProfiles;
        _getActive = getActive;
        _onSelectProfile = onSelectProfile;
        _onToggleConnect = onToggleConnect;
        _onShowWindow = onShowWindow;
        _onSettings = onSettings;
        _onExit = onExit;
        _getStatus = getStatus;
        _getTooltipProfile = getTooltipProfile ?? (() => _getActive()?.DisplayName);
        _peers = peers ?? (() => []);
        _send = send ?? ((_, _) => { });
        _localService = localService ?? (() => false);

        BuildIcons();
        _menu = new ContextMenuStrip();
        _menu.Opening += (_, _) => RebuildMenu();

        _icon = new NotifyIcon
        {
            Visible = true,
            Icon = _icons[VpnStatus.Disconnected],
            Text = TooltipFor(VpnStatus.Disconnected, null),
            ContextMenuStrip = _menu,
        };
        _icon.DoubleClick += (_, _) => _onShowWindow();
        RebuildMenu();
    }

    /// <summary>Update icon color + tooltip + balloon to reflect the current status.</summary>
    public void Update(VpnStatus status, string? extra)
    {
        var (effective, text) = GroupLabel(status, extra, _peers());
        var icon = _icons[effective];
        if (!ReferenceEquals(_icon.Icon, icon)) _icon.Icon = icon;
        if (_icon.Text != text) _icon.Text = text;
    }

    private (VpnStatus Status, string Text) GroupLabel(VpnStatus local, string? extra, TrayMember[] peers)
    {
        if (peers.Length == 0) return (local, TooltipFor(local, extra));
        var statuses = new List<VpnStatus> { local };
        bool serviceCounted = _localService();
        foreach (var member in peers)
        {
            if (member.Service && serviceCounted) continue;
            statuses.Add(member.Status);
            serviceCounted |= member.Service;
        }
        var status = statuses.Contains(VpnStatus.Error) ? VpnStatus.Error
            : statuses.Contains(VpnStatus.Connecting) ? VpnStatus.Connecting
            : statuses.Contains(VpnStatus.Connected) ? VpnStatus.Connected : VpnStatus.Disconnected;
        int connected = statuses.Count(item => item == VpnStatus.Connected);
        return (status, Loc.Lang == "ru" ? $"Qeli — подключено {connected}/{statuses.Count}"
            : $"Qeli — {connected}/{statuses.Count} connected");
    }

    public void ShowBalloon(string title, string text) =>
        _icon.ShowBalloonTip(3000, title, text, ToolTipIcon.Info);

    private string TooltipFor(VpnStatus s, string? extra) => FormatTooltip(s, extra, _getTooltipProfile());

    internal static string FormatTooltip(VpnStatus s, string? extra, string? profile)
    {
        string status = s switch
    {
        VpnStatus.Connecting => Loc.T("TrayConnecting"),
        VpnStatus.Connected => string.IsNullOrEmpty(extra) ? Loc.T("TrayConnected") : Loc.F("TrayConnectedIp", extra),
        VpnStatus.Error => string.IsNullOrEmpty(extra) ? Loc.T("TrayError") : Loc.F("TrayErrorMsg", extra),
        _ => Loc.T("TrayDisconnected"),
    };
        // Put the profile first so NotifyIcon's 63-character budget cannot hide it.
        string text = string.IsNullOrWhiteSpace(profile) ? status : profile + " — " + status;
        text = new string(text.Select(c => char.IsControl(c) ? ' ' : c).ToArray());
        int length = Math.Min(text.Length, 63);
        if(length > 0 && char.IsHighSurrogate(text[length-1])) length--;
        return text[..length];
    }

    private void RebuildMenu()
    {
        var previousItems = _menu.Items.Cast<ToolStripItem>().ToArray();
        _menu.Items.Clear();
        foreach (var item in previousItems) item.Dispose();
        var status = _getStatus();
        var active = _getActive();
        var peers = _peers();

        var header = new ToolStripMenuItem(GroupLabel(status, null, peers).Text) { Enabled = false };
        _menu.Items.Add(header);
        _menu.Items.Add(new ToolStripSeparator());

        bool busy = status is VpnStatus.Connected or VpnStatus.Connecting;
        var toggle = new ToolStripMenuItem(busy ? Loc.T("Disconnect") : Loc.T("Connect"))
        {
            Enabled = active != null,
        };
        toggle.Click += (_, _) => _onToggleConnect();
        _menu.Items.Add(toggle);

        var profilesItem = new ToolStripMenuItem(Loc.T("Profile"));
        var profiles = _getProfiles();
        if (profiles.Count == 0)
        {
            profilesItem.DropDownItems.Add(new ToolStripMenuItem(Loc.T("NoProfilesMenu")) { Enabled = false });
        }
        else
        {
            foreach (var p in profiles)
            {
                // While a tunnel is up, switching profiles is refused in the window — grey the
                // other entries here too rather than letting the click travel to
                // OnProfileSelected only to bounce back with a toast.
                var item = new ToolStripMenuItem(p.DisplayName)
                {
                    Checked = ReferenceEquals(p, active),
                    Enabled = !busy || ReferenceEquals(p, active),
                };
                item.ToolTipText = busy && !ReferenceEquals(p, active)
                    ? Loc.T("SwitchBlocked")
                    : p.Endpoint;
                var captured = p;
                item.Click += (_, _) => _onSelectProfile(captured);
                profilesItem.DropDownItems.Add(item);
            }
        }
        _menu.Items.Add(profilesItem);

        if (peers.Length > 0)
        {
            var others = new ToolStripMenuItem(Loc.Lang == "ru" ? "Другие экземпляры" : "Other instances");
            bool serviceShown = _localService();
            foreach (var peer in peers)
            {
                var name = FormatTooltip(peer.Status, null, peer.Label).Replace("&", "&&");
                var item = new ToolStripMenuItem($"{name} · PID {peer.Pid}");
                AddPeerAction(item, Loc.T("OpenWindow"), TrayActionKind.Show, peer);
                // Multiple service windows observe the same Windows service, not separate tunnels.
                if (!peer.Service || !serviceShown)
                {
                    if (peer.CanConnect || peer.CanDisconnect)
                    {
                        var action = peer.CanDisconnect ? TrayActionKind.Disconnect : TrayActionKind.Connect;
                        AddPeerAction(item, Loc.T(peer.CanDisconnect ? "Disconnect" : "Connect"), action, peer);
                    }
                    serviceShown |= peer.Service;
                }
                AddPeerAction(item, Loc.Lang == "ru" ? "Выйти из экземпляра" : "Exit this instance",
                    TrayActionKind.Exit, peer);
                others.DropDownItems.Add(item);
            }
            _menu.Items.Add(others);
        }

        _menu.Items.Add(new ToolStripSeparator());
        var show = new ToolStripMenuItem(Loc.T("OpenWindow"));
        show.Click += (_, _) => _onShowWindow();
        _menu.Items.Add(show);

        var settings = new ToolStripMenuItem(Loc.T("SettingsMenu"));
        settings.Click += (_, _) => _onSettings();
        _menu.Items.Add(settings);

        var exit = new ToolStripMenuItem(peers.Length == 0 ? Loc.T("Exit")
            : Loc.Lang == "ru" ? "Выйти из этого экземпляра" : "Exit this instance");
        exit.Click += (_, _) => _onExit();
        _menu.Items.Add(exit);
    }

    private void AddPeerAction(ToolStripMenuItem parent, string label, TrayActionKind kind, TrayMember peer)
    {
        var item = new ToolStripMenuItem(label);
        item.Click += (_, _) => _send(peer, kind);
        parent.DropDownItems.Add(item);
    }

    private void BuildIcons()
    {
        _icons[VpnStatus.Disconnected] = Branding.TrayIcon(Branding.StatusDisconnected);
        _icons[VpnStatus.Connecting] = Branding.TrayIcon(Branding.StatusConnecting);
        _icons[VpnStatus.Connected] = Branding.TrayIcon(Branding.StatusConnected);
        _icons[VpnStatus.Error] = Branding.TrayIcon(Branding.StatusError);
    }

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.Dispose();
        _menu.Dispose();
        foreach (var ic in _icons.Values) ic.Dispose();
        _icons.Clear();
    }
}
