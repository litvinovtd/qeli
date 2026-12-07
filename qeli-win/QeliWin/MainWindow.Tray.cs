using System.IO;
using System.Windows.Threading;
using Qeli.Shared.Vpn;
using QeliWin.Service;

namespace QeliWin;

public partial class MainWindow
{
    private TrayGroup? _trayGroup;
    private DispatcherTimer? _trayTimer;
    private bool _trayPolling;
    private readonly Guid _trayId = Guid.NewGuid();
    private TrayMember? _trayState;
    private (string? Selected, string? Active, string? ServiceSession, DateTime? Since) _trayProfile;
    private long? _trayLostAt;
    private bool _trayWindowRestored;

    internal void StartTrayGroup()
    {
        try { _trayGroup = new TrayGroup(); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException
            or WaitHandleCannotBeOpenedException or System.Security.SecurityException)
        {
            // Preserve the local tray if the session coordination object cannot be opened.
            System.Diagnostics.Trace.TraceWarning("Qeli tray coordination unavailable: {0}", error.Message);
            EnsureTrayIcon();
            return;
        }
        _trayTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher)
        {
            Interval = TimeSpan.FromMilliseconds(850),
        };
        _trayTimer.Tick += PollTrayGroup;
        _trayTimer.Start();
        PollTrayGroup(this, EventArgs.Empty);
    }

    private void EnsureTrayIcon()
    {
        if (_tray != null) return;
        _tray = new TrayController(
            getProfiles: () => _profiles.ToList(),
            getActive: () => Selected,
            onSelectProfile: p => Dispatcher.Invoke(() => SelectProfileFromTray(p)),
            onToggleConnect: () => Dispatcher.Invoke(() => ToggleConnection()),
            onShowWindow: () => Dispatcher.Invoke(ShowFromTray),
            onSettings: () => Dispatcher.Invoke(() => _ = OpenSettings()),
            onExit: () => Dispatcher.Invoke(ExitApp),
            getStatus: () => _status,
            getTooltipProfile: TrayProfileLabel,
            peers: () => _trayGroup?.Peers() ?? [],
            send: (member, action) => _trayGroup?.Send(member, action),
            localService: () => _serviceMode);
        _tray.Update(_status, _lastExtra);
    }

    private string? TrayProfileLabel() => _status is VpnStatus.Connected or VpnStatus.Connecting
        ? (_serviceMode ? _svc?.ProfileName : _activeProfile?.DisplayName)
        : Selected?.DisplayName;

    // Called on the window's dispatcher. The revision prevents a delayed tray click from
    // applying to a different profile or from reversing a connect/disconnect already in flight.
    private TrayMember GetOwnTrayState()
    {
        bool busy = _serviceBusy || _settingsOpen || _toggleBusy || _exiting;
        // Use the existing service poll. Do not query SCM or touch service storage from tray polling.
        bool active = _serviceMode
            ? (_status is VpnStatus.Connected or VpnStatus.Connecting || _svc?.Status == nameof(VpnStatus.Error))
            : _tunnel.IsRunning;
        string label = TrayProfileLabel() ?? "";
        label = new string(label.Where(c => !char.IsControl(c)).Take(96).ToArray());
        if (label.Length > 0 && char.IsHighSurrogate(label[^1])) label = label[..^1];
        var profile = (Selected?.Id, _serviceMode ? _svc?.ProfileId : _activeProfile?.Id,
            _svc?.SessionId, _serviceMode ? _svc?.Since : _tunnel.ConnectedSince);
        var member = new TrayMember(_trayId, Environment.ProcessId, _trayState?.Revision ?? 1, label,
            _status, _serviceMode, !busy && !active && (_serviceMode || Selected != null), !busy && active);
        if (_trayState != null && (member != _trayState || profile != _trayProfile))
            member = member with { Revision = member.Revision + 1 };
        _trayProfile = profile;
        return _trayState = member;
    }

    private async void PollTrayGroup(object? sender, EventArgs e)
    {
        if (_trayPolling || _exiting || _trayGroup is not { } group) return;
        _trayPolling = true;
        try
        {
            if (group.TryBecomeOwner())
            {
                EnsureTrayIcon();
                _tray?.Update(_status, _lastExtra);
                _trayLostAt = null;
                _trayWindowRestored = false;
                return;
            }
            var poll = await group.PollAsync(GetOwnTrayState());
            if (_exiting || !ReferenceEquals(_trayGroup, group)) return;
            if (!poll.Online) { TrayUnavailable(); return; }
            _trayLostAt = null;
            _trayWindowRestored = false;
            if (poll.Action is { } action && action.AppliesTo(GetOwnTrayState(), Environment.TickCount64))
            {
                switch (action.Kind)
                {
                    case TrayActionKind.Show: ShowFromTray(); break;
                    case TrayActionKind.Connect: ToggleConnection(connectRequested: true); break;
                    case TrayActionKind.Disconnect: ToggleConnection(connectRequested: false); break;
                    case TrayActionKind.Exit when !_serviceBusy && !_settingsOpen && !_toggleBusy:
                        ExitApp();
                        break;
                }
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException
            or System.Security.SecurityException)
        {
            if (!_trayLostAt.HasValue)
                System.Diagnostics.Trace.TraceWarning("Qeli tray coordination will retry: {0}", error.Message);
            TrayUnavailable();
        }
        finally { _trayPolling = false; }
    }

    private void TrayUnavailable()
    {
        long now = Environment.TickCount64;
        _trayLostAt ??= now;
        // If a hung owner still holds the lease, the window must remain reachable
        // from the taskbar without publishing a second icon or touching its tunnel.
        if (now - _trayLostAt >= TrayRoster.LeaseMs && !IsVisible && !_exiting && !_trayWindowRestored)
        {
            _trayWindowRestored = true;
            WindowState = System.Windows.WindowState.Normal;
            Show();
        }
    }

    private void DisposeTrayGroup()
    {
        if (_trayTimer is { } timer)
        {
            timer.Stop();
            timer.Tick -= PollTrayGroup;
            _trayTimer = null;
        }
        // Hide this icon before unlocking the lease; no two healthy owners show it at once.
        _tray?.Dispose();
        _tray = null;
        _trayGroup?.Dispose();
        _trayGroup = null;
    }
}
