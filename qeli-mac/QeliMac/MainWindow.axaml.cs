using System.Collections.ObjectModel;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Media;
using Avalonia.Threading;
using QeliMac.Model;
using QeliMac.Service;
using QeliMac.Vpn;
using Qeli.Shared;
using Qeli.Shared.Model;
using Qeli.Shared.Vpn;

namespace QeliMac;

public partial class MainWindow : Window
{
    [DllImport("libc")] private static extern uint geteuid();

    private readonly ObservableCollection<VpnConfig> _profiles = new();
    private readonly VpnTunnel _tunnel = new();
    // The profile the tunnel is currently running (last passed to _tunnel.Start). Its
    // reconnect loop lives inside the tunnel, decoupled from the list — so deleting or
    // editing THIS profile must stop/restart the tunnel, or the old loop keeps hammering
    // the stale server IP after the config is gone/changed. Cleared when the tunnel stops.
    private VpnConfig? _activeProfile;
    // Set while the app changes the profile selection/list programmatically (startup, edit,
    // import, delete, filter), so the OnProfileSelected auto-restart fires ONLY for a genuine
    // user pick — not for a selection that shifts because the collection/filter was mutated.
    private bool _suppressAutoSwitch;
    private long _profileRevision;
    private VpnStatus _status = VpnStatus.Disconnected;
    // Status observed when the current Connect/Disconnect began, so the poll can tell a
    // state the daemon has actually REACHED from the one it started in.
    private VpnStatus _statusAtToggle = VpnStatus.Disconnected;
    private VpnStatus _prevStatus = VpnStatus.Disconnected;
    private string? _lastExtra;
    private TrayController? _tray;
    private bool _exiting;
    private int _exitStarted;

    // PER-PROFILE log buffers (keyed by VpnConfig.Id). The tunnel runs ONE profile at a
    // time, so a log line belongs to the running profile (_activeProfile) — or, when idle,
    // to the selected one. Selecting a profile shows that profile's buffer (separate logs).
    // Producers append directly to a bounded store, not to an unbounded dispatcher
    // queue. Only the visible log is materialized, at most four times per second.
    private readonly DesktopLogBuffer _logs = new();
    private readonly BufferedLogView _logView;
    private const string ServiceLogKey = "service:";

    // Update check (opt-in; notification-only): once per app run, only while the tunnel is up.
    private bool _updateChecked;
    private string? _updateUrl;

    // launchd-daemon mode: the VPN runs in the daemon; the GUI polls its status/log.
    private bool _serviceMode;
    private DispatcherTimer? _serviceTimer;
    private string _serviceLogText = "";

    // Sample while connected even in the tray; only the visible dashboard is rendered.
    private DispatcherTimer? _statsTimer;
    private readonly TunnelStats _tunnelStats;
    private TunnelStats.Frame? _lastStats;
    private ServiceStatus? _svc;                      // last daemon snapshot (service mode)

    // Connecting spinner (rotating arc on the status dot).
    private DispatcherTimer? _spinTimer;
    private readonly RotateTransform _spinRotate = new();

    public MainWindow() : this(new(), layoutOnly: false) { }

    internal MainWindow(TunnelStats tunnelStats, bool layoutOnly)
    {
        _tunnelStats = tunnelStats;
        InitializeComponent();
        _logView = new BufferedLogView(LogBox, _logs, () => VisibleLogKey);
        ApplyTileLabels();
        if (layoutOnly)
        {
            Closed += (_, _) => _logView.Dispose();
            return;
        }
        PropertyChanged += (_, change) =>
        {
            if (change.Property == IsVisibleProperty || change.Property == WindowStateProperty)
                UpdatePresentationState();
        };
        Closed += (_, _) =>
        {
            _logView.Dispose();
            _statsTimer?.Stop();
            _spinTimer?.Stop();
            _probeTimer?.Stop();
            StopServicePolling();
            _tunnel.LogLine -= OnLog;
        };
        _tunnel.LogLevel = AppSettings.Current.LogLevel;
        ProfilesList.ItemsSource = _profiles;

        Icon = Ui.Icon(Branding.AppIconPng(64));
        LogoImage.Source = Ui.Png(Branding.LogoPng(64));
        VersionText.Text = $"v{AboutWindow.AppVersion()}";

        StatusSpinner.RenderTransform = _spinRotate;
        // Amber connecting spinner so "connecting / reconnecting / TUN-not-up-yet" reads
        // as a distinct YELLOW light (like OpenVPN / TunSafe), not the blue accent (#69).
        var a = Color.Parse("#F0A911");
        StatusSpinner.Stroke = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
            EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
            GradientStops =
            {
                new GradientStop(a, 0.0),
                new GradientStop(Color.FromArgb(25, a.R, a.G, a.B), 1.0),
            },
        };

        foreach (var p in ProfileStore.Load()) _profiles.Add(p);
        if (_profiles.Count > 0)
        {
            // Restore the last-selected profile across launches (5.1); fall back to the
            // first row if nothing was persisted yet or that profile has been deleted.
            var lastId = AppSettings.Current.LastProfile;
            ProfilesList.SelectedItem =
                (lastId != null ? _profiles.FirstOrDefault(x => x.Id == lastId) : null) ?? _profiles[0];
        }
        UpdateEmptyHint();
        CheckReachabilityAll();
        ConfigureProbeTimer(); // start auto-poll (no-op when auto is off)

        _tunnel.LogLine += OnLog;
        _tunnel.StatusChanged += OnStatus;
        _tunnel.RunCompleted += OnTunnelRunCompleted;
        _tunnel.ConnectionDropped += _ =>
            Dispatcher.UIThread.Post(() => Toast.Show(ToastKind.Error, Loc.T("ToastConnLost"), Loc.T("Reconnecting")));

        // Proactively cycle the tunnel on a network change (Wi-Fi <-> Ethernet, interface
        // flap). Resume-from-sleep is handled by the data-plane suspend detector in
        // VpnTunnelBase (macOS wake needs no native hook here). Debounced + no-op unless up.
        System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged += (_, _) =>
            _tunnel.OnNetworkChanged();

        // The menu-bar tray icon is best-effort: a failure to create the native status
        // item must never take the whole app down (the window still works).
        if (!App.ShotMode)
        {
            try
            {
                _tray = new TrayController(
                    getProfiles: () => _profiles.ToList(),
                    // In daemon mode the "active" profile is the one the daemon is configured to
                    // run (ServiceProfile), not the transient list selection — otherwise the tray
                    // checkmark claimed a profile was active that the daemon wasn't running. (M3)
                    getActive: () => _serviceMode
                        ? (ResolveProfile(AppSettings.Current.ServiceProfile) ?? Selected)
                        : Selected,
                    onSelectProfile: p => Dispatcher.UIThread.Post(() => SelectProfileFromTray(p)),
                    onToggleConnect: () => Dispatcher.UIThread.Post(() => ToggleConnection()),
                    onShowWindow: () => Dispatcher.UIThread.Post(ShowFromTray),
                    onSettings: () => Dispatcher.UIThread.Post(() => _ = OpenSettings()),
                    onExit: () => Dispatcher.UIThread.Post(ExitApp),
                    getStatus: () => _status);
            }
            catch (Exception ex) { Program.LogStartupError(new Exception("tray init failed", ex)); }
        }

        Toast.Enabled = AppSettings.Current.ToastsEnabled;

        Closing += OnWindowClosing;

        RefreshServiceMode();
        RenderStatus(_status, _lastExtra); // localized initial status
    }

#if QELI_BUILD_TOOLS
    /// <summary>Seed sample profiles for an offscreen UI screenshot.</summary>
    internal void ShotSeed(params VpnConfig[] ps)
    {
        foreach (var p in ps) { p.Reachability = ProfileReachability.Reachable; p.LatencyMs = 38; _profiles.Add(p); }
        ApplyFilter();
        if (_profiles.Count > 0) ProfilesList.SelectedIndex = 0;
        UpdateEmptyHint();
        OnProfileSelected(this, null);
    }
#endif

    private VpnConfig? Selected => ProfilesList.SelectedItem as VpnConfig;

    private string VisibleLogKey => _serviceMode ? ServiceLogKey : LogKey(Selected);
    private bool CanRenderUi => IsVisible && WindowState != WindowState.Minimized && !_exiting;

    private void SetActiveProfile(VpnConfig? profile)
    {
        _activeProfile = profile;
        _logs.SetTarget(LogKey(profile ?? Selected));
    }

    private void UpdatePresentationState()
    {
        bool visible = CanRenderUi;
        // The daemon continues writing its bounded log while the GUI is hidden.
        // Read its latest tail once on return, instead of copying it every second.
        if (visible && _serviceMode) TailServiceLog();
        _logView.SetActive(visible);
        if (visible) RenderStats(_serviceMode && TunnelStats.FreshConnectedService(_svc, DateTime.UtcNow) is null
            ? null : _lastStats);
        if (visible && _status == VpnStatus.Connecting) StartSpinner();
        else _spinTimer?.Stop();
    }

    private IBrush B(string key) => this.FindResource(key) as IBrush ?? Brushes.Gray;

    // ── spinner ──────────────────────────────────────────────────────────────────
    private void StartSpinner()
    {
        StatusDot.IsVisible = false;
        StatusSpinner.IsVisible = true;
        _spinTimer ??= new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(20) };
        _spinTimer.Tick -= SpinTick;
        _spinTimer.Tick += SpinTick;
        if (CanRenderUi) _spinTimer.Start();
    }

    private void SpinTick(object? sender, EventArgs e)
    {
        if (CanRenderUi && _status == VpnStatus.Connecting) _spinRotate.Angle = (_spinRotate.Angle + 8) % 360;
    }

    private void StopSpinner()
    {
        _spinTimer?.Stop();
        StatusSpinner.IsVisible = false;
        StatusDot.IsVisible = true;
    }

    private void UpdateEmptyHint() => EmptyHint.IsVisible = _profiles.Count == 0;

    // ── window / tray plumbing ──────────────────────────────────────────────────
    private void OnWindowClosing(object? sender, WindowClosingEventArgs e)
    {
        if (_exiting)
        {
            try { _tunnel.Stop(); } catch { }
            _tray?.Dispose();
            return;
        }
        e.Cancel = true;
        Hide();
        _tray?.ShowBalloon("Qeli", Loc.T("TrayBalloon"));
    }

    private void ShowFromTray()
    {
        Show();
        WindowState = WindowState.Normal;
        Activate();
        CheckReachabilityAll();
    }

    private void OnAbout(object? sender, RoutedEventArgs e) => _ = new AboutWindow(this).ShowDialog(this);

    private void OnSettings(object? sender, RoutedEventArgs e) => _ = OpenSettings();

    private async Task OpenSettings()
    {
        bool saved = await SettingsWindow.ShowAsync(this, _profiles);
        if (saved)
        {
            _tunnel.LogLevel = AppSettings.Current.LogLevel;
            await ApplyServiceSettings();
            ReapplyLanguage(); // language may have changed (live)
            ConfigureProbeTimer(); // auto-poll toggle / interval may have changed
        }
    }

    /// <summary>Resolve a saved profile reference (service / auto-connect) to a live profile.
    /// New settings store the stable <see cref="VpnConfig.Id"/>; older ones stored a
    /// DisplayName — which collides across accounts on one server and silently picked the
    /// wrong one. Match by Id first, then fall back to the legacy string forms so an upgrade
    /// keeps working until the user re-saves Settings (which rewrites it as an Id).</summary>
    private VpnConfig? ResolveProfile(string? saved)
    {
        if (string.IsNullOrEmpty(saved)) return null;
        // Stable Id is the authoritative match.
        var byId = _profiles.FirstOrDefault(x => x.Id == saved);
        if (byId != null) return byId;
        // Legacy fallbacks (pre-Id saves): DisplayName, then Name — but ONLY when the match
        // is UNAMBIGUOUS. Two accounts on one server share a DisplayName/Name, and the old
        // `ServerAddress` fallback made that collision resolve to whichever came first,
        // silently auto-connecting / running the wrong account. Drop the ServerAddress
        // fallback and refuse an ambiguous legacy match (caller falls back / prompts). (M5)
        var byName = _profiles.Where(x => x.DisplayName == saved).ToList();
        if (byName.Count == 0) byName = _profiles.Where(x => x.Name == saved).ToList();
        return byName.Count == 1 ? byName[0] : null;
    }

    /// <summary>Called by App at launch: auto-connect to the configured profile if enabled.</summary>
    public async void RunStartupActions()
    {
        if (_serviceMode) return; // the daemon owns the VPN
        var s = AppSettings.Current;
        if (!s.AutoConnect) return;
        var p = ResolveProfile(s.AutoConnectProfile) ?? Selected ?? _profiles.FirstOrDefault();
        if (p == null) return;
        Programmatic(() => ProfilesList.SelectedItem = p);
        LogClear();
        await StartTunnel(p);
    }

    // ── launchd-daemon mode ──────────────────────────────────────────────────────
    private void RefreshServiceMode()
    {
        bool nowService = ServiceManager.IsInstalled();
        bool changed = nowService != _serviceMode;
        _serviceMode = nowService;
        if (changed)
        {
            _svc = null;
            _tunnelStats.History.Clear();
            ResetTiles();
        }
        if (nowService)
        {
            ConnectBtn.IsEnabled = true;
            if (changed) { _serviceLogText = ""; LogClear(); }
        }
        // The timer runs in BOTH modes on purpose: it is the only thing that notices the
        // daemon appearing or going away. It used to be stopped outside daemon mode, which
        // made the mode a one-shot decision taken when the window opened — so a daemon
        // installed afterwards was invisible until the app was restarted.
        StartServicePolling();
    }

    private void StartServicePolling()
    {
        if (_serviceTimer != null) return;
        _serviceTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _serviceTimer.Tick += ServicePollTick;
        _serviceTimer.Start();
    }

    private void StopServicePolling()
    {
        if (_serviceTimer == null) return;
        _serviceTimer.Stop();
        _serviceTimer.Tick -= ServicePollTick;
        _serviceTimer = null;
    }

    private void ServicePollTick(object? sender, EventArgs e)
    {
        // Re-evaluate instead of trusting the value latched when the window opened. The daemon
        // can appear or disappear without this window doing anything — installed from a
        // terminal, removed by hand, or installed by an elevated helper whose failure the GUI
        // mis-read — and this flag decides which path Connect takes. A window opened while no
        // daemon existed kept answering "Connecting requires root" for as long as it stayed
        // open, however healthy the daemon actually was.
        if (ServiceManager.IsInstalled() != _serviceMode) RefreshServiceMode();
        if (!_serviceMode) return;
        ServiceObservation observation;
        try { observation = ServiceObservation.Resolve(ServiceState.ReadStatus(), DateTime.Now); }
        catch (Exception error) { observation = new(VpnStatus.Error, error.Message, null); }
        _svc = observation.Snapshot;
        var status = observation.Status;
        var extra = observation.Extra;
        if (status != _status || extra != _lastExtra) OnStatus(status, extra);

        // Release the button as soon as the daemon has actually REACHED a new settled state,
        // without waiting for the privileged helper to return. Those are different moments:
        // the helper waits on launchctl, which reports back long after the daemon is up or
        // gone, so the window ended up showing a "Connect" caption on a button that could not
        // be pressed. What the user is waiting for is the state change, and it has happened.
        // The helper's own cleanup re-asserts the same enabled state later, harmlessly.
        if (_toggleBusy && status != _statusAtToggle
            && status is VpnStatus.Connected or VpnStatus.Disconnected or VpnStatus.Error)
        {
            _toggleBusy = false;
            ConnectBtn.IsEnabled = _serviceMode || Selected != null;
        }
        if (CanRenderUi) TailServiceLog();
    }

    private void TailServiceLog()
    {
        try
        {
            var text = ServiceState.ReadLog();
            string added = ServiceObservation.LogDelta(_serviceLogText, text);
            _serviceLogText = text;
            if (added.Length > 0) LogAppend(added);
        }
        catch { /* ignore transient IO */ }
    }

    private async Task<bool> ApplyServiceSettings(bool connectRequested = false, VpnConfig? selectedOverride = null)
    {
        var s = AppSettings.Current;
        try
        {
            if (selectedOverride is not null || s.ServiceEnabled)
            {
                var p = selectedOverride ?? ResolveProfile(s.ServiceProfile);
                if (p == null)
                {
                    await Dialogs.InfoAsync(this, Loc.T("NoServiceProfile"), Loc.T("ServiceWord"));
                    return false;
                }
                if (p.UsesAppFilter)
                    await Task.Run(PerAppController.PrepareInstallation);
                // Avoid two tunnels fighting over the utun device.
                if (!_serviceMode && _status is VpnStatus.Connected or VpnStatus.Connecting)
                    await Task.Run(_tunnel.Stop);
                p = ServiceProfileTransition.Snapshot(p, s.LogLevel);

                if (ServiceManager.NeedsElevation)
                {
                    // GUI runs as the ordinary user: hand the profile to a one-shot
                    // root helper (single native admin prompt) that encrypts it into
                    // the shared dir and installs the daemon.
                    if (!await InstallDaemonElevated(p, connectRequested)) return false;
                }
                else
                {
                    await Task.Run(() => ServiceProfileTransition.Current.Apply(p, connectRequested));
                }
            }
            else if (ServiceManager.IsInstalled())
            {
                if (ServiceManager.NeedsElevation)
                {
                    var (ok, msg, canceled) = await Task.Run(() => ServiceManager.RunSelfElevated("daemon-uninstall"));
                    if (!ok)
                    {
                        if (!canceled) await Dialogs.InfoAsync(this, Loc.F("ServiceApplyError", msg), Loc.T("ServiceWord"));
                        return false;
                    }
                }
                else await Task.Run(() => ServiceProfileTransition.Current.Apply(null, false));
            }
            return true;
        }
        catch (Exception ex)
        {
            await Dialogs.InfoAsync(this, Loc.F("ServiceApplyError", ex.Message), Loc.T("ServiceWord"));
            return false;
        }
        finally
        {
            // In `finally`, because every early `return` above (no profile, install failed,
            // user cancelled the password prompt) used to skip this and leave the window
            // convinced the daemon was absent — after which Connect refused with "Connecting
            // requires root" even though the daemon was installed and running.
            RefreshServiceMode();
        }
    }

    /// <summary>Write the chosen profile to a short-lived user-only temp file and run the root
    /// <c>daemon-install</c> helper through the native admin prompt. The helper encrypts
    /// the profile into the shared dir and (re)installs the daemon, and the GUI deletes the temp
    /// file. Returns false (with an error dialog) on failure; silent on user-cancel.
    /// </summary>
    private async Task<bool> InstallDaemonElevated(VpnConfig p, bool connectRequested)
    {
        var dir = Paths.UserDir;
        Directory.CreateDirectory(dir);
        var tmp = System.IO.Path.Combine(
            dir,
            $".pending-daemon-profile-{Guid.NewGuid():N}.json"
        );
        try
        {
            byte[] profileBytes = ServiceProfileCodec.Plaintext(p);
            string profileDigest;
            try
            {
                profileDigest = Convert.ToHexString(SHA256.HashData(profileBytes));
                var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
                if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                using var fs = new FileStream(tmp, options);
                fs.Write(profileBytes); fs.Flush(flushToDisk: true);
            }
            finally { CryptographicOperations.ZeroMemory(profileBytes); }
            var (ok, msg, canceled) = await Task.Run(() =>
                ServiceManager.RunSelfElevated("daemon-install", tmp, profileDigest, connectRequested ? "1" : "0"));
            if (!ok)
            {
                if (!canceled)
                    await Dialogs.InfoAsync(this, Loc.F("ServiceApplyError", msg), Loc.T("ServiceWord"));
                return false;
            }
            return true;
        }
        finally
        {
            // The GUI owns the temporary file and removes it after success, cancel or error.
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
        }
    }

    private async Task ToggleService()
    {
        // In daemon mode the Connect button starts/stops the launchd daemon. Base the
        // intent on the polled status (privilege-independent), and route the privileged
        // launchctl call through the admin prompt when the GUI runs as a normal user.
        bool running = _status is VpnStatus.Connected or VpnStatus.Connecting;
        try
        {
            // Sync the daemon to the SELECTED profile before starting. The daemon runs
            // AppSettings.ServiceProfile, but the list lets the user pick a profile — so
            // selecting X and pressing Connect used to silently start whatever ServiceProfile
            // last held (Y). Reconfigure to the selection when it differs, so what you select
            // is what connects (matching non-daemon mode). No-op (and no admin prompt) when the
            // selection already is the configured daemon profile. (client-audit M3)
            if (!running)
            {
                var sel = Selected;
                if (sel is null) throw new InvalidOperationException(Loc.T("NoServiceProfile"));
                if (await ApplyServiceSettings(connectRequested: true, selectedOverride: sel))
                {
                    var settings = AppSettings.Snapshot(AppSettings.Current);
                    settings.ServiceProfile = sel.Id; settings.ServiceEnabled = true; settings.Save();
                }
                return;
            }
            if (ServiceManager.NeedsElevation)
            {
                var verb = running ? "daemon-stop" : "daemon-start";
                var (ok, msg, canceled) = await Task.Run(() => ServiceManager.RunSelfElevated(verb));
                if (!ok && !canceled)
                    await Dialogs.InfoAsync(this, Loc.F("ServiceControlError", msg), Loc.T("ServiceWord"));
            }
            else
            {
                if (running) await Task.Run(ServiceManager.Stop);
                else await Task.Run(ServiceManager.Start);
            }
        }
        catch (Exception ex)
        {
            await Dialogs.InfoAsync(this, Loc.F("ServiceControlError", ex.Message), Loc.T("ServiceWord"));
        }
        ServicePollTick(null, EventArgs.Empty);
    }

    internal async void ExitApp()
    {
        if (Interlocked.Exchange(ref _exitStarted, 1) != 0) return;
        _exiting = true;
        UpdatePresentationState();
        try
        {
            await Task.Run(_tunnel.Stop);
        }
        catch (Exception error)
        {
            Interlocked.Exchange(ref _exitStarted, 0);
            _exiting = false;
            UpdatePresentationState();
            (Application.Current as App)?.ResetTerminationSignal();
            await Dialogs.InfoAsync(this, error.Message, "Qeli");
            return;
        }

        try { _tray?.Dispose(); } catch { }
        _tray = null;
        (Application.Current?.ApplicationLifetime as IClassicDesktopStyleApplicationLifetime)?.Shutdown();
    }

    private void SelectProfileFromTray(VpnConfig p)
    {
        // Routes through OnProfileSelected, which restarts the tunnel on `p` (and clears the
        // log) if one is running on a different profile — one code path with the list pick.
        ProfilesList.SelectedItem = p;
    }

    // ── tunnel events (marshalled to UI thread) ─────────────────────────────────
    private void OnLog(string line) =>
        // Stamp shape follows Settings → Log timestamp. The default stays local
        // date + time + ms — readable at a glance and precise enough to read reconnect /
        // MTU-probe timing off the log (the ISO-8601 UTC stamp confused users whose wall
        // clock differs from Z). Read per line, so it applies without a restart.
        // Capture directly, including while hidden/busy: no per-line dispatcher
        // jobs retaining strings/windows, and no selection lookup off the UI thread.
        _logs.AppendCurrent($"{Qeli.Shared.LogTime.Prefix(AppSettings.Current.LogTimeFormat)}{line}\n");

    private void OnStatus(VpnStatus status, string? extra) =>
        Dispatcher.UIThread.Post(() =>
        {
            RenderStatus(status, extra);
            switch (status)
            {
                case VpnStatus.Connected:
                    Toast.Show(ToastKind.Success, Loc.T("ToastConnected"),
                        $"{Selected?.DisplayName}{(string.IsNullOrEmpty(extra) ? "" : $" · {extra}")}");
                    _ = MaybeCheckForUpdatesAsync();
                    break;
                case VpnStatus.Error:
                    Toast.Show(ToastKind.Error, Loc.T("ToastConnError"), extra ?? "");
                    break;
                case VpnStatus.Disconnected:
                    if (_prevStatus is VpnStatus.Connected or VpnStatus.Connecting)
                        Toast.Show(ToastKind.Info, Loc.T("ToastDisconnected"), Selected?.DisplayName ?? "");
                    // An old queued status must never clear a profile whose replacement
                    // generation is already running. Normal Stop joins and clears its task
                    // before publishing Disconnected, so IsRunning is false in the real case.
                    if (!_tunnel.IsRunning)
                    {
                        SetActiveProfile(null);
                        CheckReachabilityAll();
                    }
                    break;
            }
            _prevStatus = status;
        });

    private void OnTunnelRunCompleted() =>
        Dispatcher.UIThread.Post(() =>
        {
            // A terminal Error is emitted from inside the run task, where IsRunning still
            // correctly reports true. Re-render after completion so the macOS button/profile
            // lock cannot remain stuck on Disconnect exactly like the Windows frontend.
            if (_status != VpnStatus.Error || _tunnel.IsRunning) return;
            SetActiveProfile(null);
            RenderStatus(_status, _lastExtra);
            CheckReachabilityAll();
        });

    /// <summary>True while the data-plane tunnel is up. Gates the update check so its request
    /// only ever travels inside the tunnel (hides the real IP + the "runs qeli" fingerprint).</summary>
    public bool IsTunnelUp => _status == VpnStatus.Connected;

    /// <summary>Opt-in, notification-only update check. Runs once per app session, only while the
    /// tunnel is up, and fails soft (any error → nothing shown).</summary>
    private async Task MaybeCheckForUpdatesAsync()
    {
        if (!AppSettings.Current.CheckForUpdates || _updateChecked) return;
        _updateChecked = true;
        if (_status != VpnStatus.Connected) return; // privacy: only through the tunnel
        var info = await UpdateChecker.CheckAsync(AboutWindow.AppVersion());
        if (info is { IsNewer: true })
            Dispatcher.UIThread.Post(() => ShowUpdateAvailable(info));
    }

    /// <summary>Reveal the dismissible "update available" link in the log header. Public so the
    /// manual check in <see cref="AboutWindow"/> can light it up too.</summary>
    public void ShowUpdateAvailable(UpdateInfo info)
    {
        _updateUrl = info.ReleaseUrl;
        UpdateText.Text = Loc.F("UpdateAvailable", info.LatestVersion);
        UpdateText.IsVisible = true;
    }

    private void OnUpdateClick(object? sender, Avalonia.Input.PointerPressedEventArgs e)
    {
        if (!string.IsNullOrEmpty(_updateUrl)) OpenUrl(_updateUrl);
    }

    /// <summary>Open a URL in the default browser (the release page). Fail-soft.</summary>
    public static void OpenUrl(string url)
    {
        try
        {
            using var _ = System.Diagnostics.Process.Start(
                new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch { /* no browser / bad url — ignore */ }
    }

    /// <summary>Update the status visuals (no toasts). Re-runnable for live language switch.</summary>
    private void RenderStatus(VpnStatus status, string? extra)
    {
        _status = status;
        if (status is VpnStatus.Connected or VpnStatus.Connecting)
            _profileReachabilityGeneration.Clear();
        _lastExtra = extra;
        _tray?.Update(status, extra);

        // Visual half of "can't switch profiles while connected": add the `locked` class so
        // the stylesheet greys out every profile row except the running (selected) one. The
        // functional refusal lives in OnProfileSelected; this just makes it obvious before
        // the click. Connecting counts too — the tunnel is already bound to a profile.
        ProfilesList.Classes.Set("locked", status is VpnStatus.Connected or VpnStatus.Connecting);

        if (status != VpnStatus.Connected) StopStatsTimer();
        ToolTip.SetTip(DetailText, null);

        switch (status)
        {
            case VpnStatus.Connecting:
                StartSpinner();
                StatusText.Text = Loc.T("StatusConnecting");
                StatusText.Foreground = B("Fg");
                DetailText.Text = Selected?.Endpoint ?? "";
                ConnectBtn.Content = Loc.T("Disconnect");
                break;

            case VpnStatus.Connected:
                StopSpinner();
                StatusDot.Fill = B("StatusConnected");
                StatusText.Text = Loc.T("StatusConnected");
                StatusText.Foreground = B("Fg");
                // The address tiles use typed fields, but keep the existing degraded
                // warning visible in the status banner rather than mixing it with an IP.
                const string degradedMarker = " (degraded:";
                int warning = extra?.IndexOf(degradedMarker, StringComparison.Ordinal) ?? -1;
                DetailText.Text = warning >= 0 ? extra![(warning + 1)..] : Selected?.Endpoint ?? "";
                if (warning >= 0) ToolTip.SetTip(DetailText, DetailText.Text);
                ConnectBtn.Content = Loc.T("Disconnect");
                if (_statsTimer?.IsEnabled != true) StartStatsTimer();
                break;

            case VpnStatus.Error:
                StopSpinner();
                StatusDot.Fill = B("StatusError");
                StatusText.Text = Loc.T("StatusError");
                StatusText.Foreground = B("Danger");
                if (!string.IsNullOrEmpty(extra)) DetailText.Text = extra;
                ConnectBtn.Content = _tunnel.IsRunning ? Loc.T("Disconnect") : Loc.T("Connect");
                break;

            default: // Disconnected
                StopSpinner();
                StatusDot.Fill = B("StatusDisconnected");
                StatusText.Text = Loc.T("StatusDisconnected");
                StatusText.Foreground = B("Fg");
                DetailText.Text = Selected?.Endpoint ?? Loc.T("SelectProfile");
                ConnectBtn.Content = Loc.T("Connect");
                break;
        }
    }

    private void ReapplyLanguage()
    {
        ApplyTileLabels();
        RenderStatus(_status, _lastExtra);
    }

    internal void ApplyTileLabels()
    {
        DownLabel.Text = "↓ " + Loc.T("StatDownload");
        UpLabel.Text = "↑ " + Loc.T("StatUpload");
        SessionLabel.Text = "⏱ " + Loc.T("StatSession");
        IpLabel.Text = Loc.T("StatTunnelIp");
        TrafficLegend.Text = Loc.T("TrafficLegend");
        SetCopyLabel(CopyIpv4, Loc.T("CopyIpv4"));
        SetCopyLabel(CopyIpv6, Loc.T("CopyIpv6"));

        static void SetCopyLabel(Button button, string text)
        {
            ToolTip.SetTip(button, text);
            AutomationProperties.SetName(button, text);
        }
    }

    // ── per-profile log helpers ─────────────────────────────────────────────────────
    private static string LogKey(VpnConfig? p) => p?.Id ?? "";

    /// <summary>Wipe one profile's log (a fresh connect starts a clean session log).</summary>
    private void ClearLog(VpnConfig? p)
    {
        _logs.Clear(_serviceMode ? ServiceLogKey : LogKey(p));
        _logView.Flush();
    }

    /// <summary>Clear the currently-viewed profile's log (the Clear button).</summary>
    private void LogClear() => ClearLog(Selected);

    private void LogAppend(string text)
    {
        _logs.Append(_serviceMode ? ServiceLogKey : LogKey(_activeProfile ?? Selected), text);
    }

    // ── search filter ────────────────────────────────────────────────────────────
    private bool _searchFocused;
    private void OnSearchChanged(object? sender, TextChangedEventArgs e)
    {
        bool empty = string.IsNullOrEmpty(SearchBox.Text);
        // Placeholder shows only when empty AND unfocused — otherwise the caret
        // overlaps the hint text. Hidden while typing or focused.
        SearchPlaceholder.IsVisible = empty && !_searchFocused;
        ClearSearchBtn.IsVisible = !empty;
        ApplyFilter();
    }

    private void OnSearchGotFocus(object? sender, GotFocusEventArgs e)
    {
        _searchFocused = true;
        SearchPlaceholder.IsVisible = false;
    }

    private void OnSearchLostFocus(object? sender, RoutedEventArgs e)
    {
        _searchFocused = false;
        SearchPlaceholder.IsVisible = string.IsNullOrEmpty(SearchBox.Text);
    }

    // Log toolbar actions (the log fills the right column and is always open).
    private void OnCopyLog(object? sender, RoutedEventArgs e)
    {
        if (_serviceMode) TailServiceLog();
        string text = _logs.Read(VisibleLogKey);
        if (text.Length > 0)
            TopLevel.GetTopLevel(this)?.Clipboard?.SetTextAsync(text);
    }

    private void OnClearLog(object? sender, RoutedEventArgs e) => LogClear();

    private void OnClearSearch(object? sender, RoutedEventArgs e)
    {
        SearchBox.Text = "";
        SearchBox.Focus();
    }

    private void ApplyFilter()
    {
        var q = SearchBox.Text?.Trim();
        // Capture the STABLE id, not the object reference: an Edit/Duplicate replaces the
        // VpnConfig instance, so restoring `SelectedItem = prev` (the old object) silently
        // loses the selection once ItemsSource is swapped to a new list (the macOS bug).
        var prevId = Selected?.Id;
        if (string.IsNullOrEmpty(q))
        {
            ProfilesList.ItemsSource = _profiles;
        }
        else
        {
            ProfilesList.ItemsSource = _profiles.Where(c =>
                c.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                c.Endpoint.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();
        }
        if (prevId != null && ProfilesList.ItemsSource is IEnumerable<VpnConfig> src)
            Programmatic(() => ProfilesList.SelectedItem = src.FirstOrDefault(x => x.Id == prevId));
    }

    // ── profile UI ──────────────────────────────────────────────────────────────

    /// <summary>Run a selection/list/filter mutation with the auto-switch restart suppressed,
    /// so programmatic selection changes don't restart the tunnel — only a genuine user pick
    /// in <see cref="OnProfileSelected"/> does.</summary>
    private void Programmatic(Action mutate)
    {
        bool prev = _suppressAutoSwitch;
        _suppressAutoSwitch = true;
        try { mutate(); } finally { _suppressAutoSwitch = prev; }
    }

    private async void OnProfileSelected(object? sender, SelectionChangedEventArgs? e)
    {
        var p = Selected;
        ConnectBtn.IsEnabled = _serviceMode || p != null;
        // Ignore the transient null selection while a filter hides the current row.
        if (p == null) return;

        // Connected/Connecting: switching profiles is REFUSED — it used to silently tear the
        // live tunnel down and restart it on the newly picked profile. Checked FIRST, before
        // the log is re-rendered and before LastProfile is persisted, so a refused pick neither
        // swaps the log view nor becomes what the next launch restores.
        //
        // Gate on _status, NOT _activeProfile: on a stable connection _activeProfile is set,
        // but it is null in service mode and after a transient reconnect, and the earlier
        // version keyed off it and so let the switch through. Revert to the row that WAS
        // selected (e.RemovedItems) — the running profile while connected — deferred via the
        // dispatcher, since setting the selection synchronously inside a SelectionChanged
        // handler isn't reliably honored (the reason the previous revert didn't stick).
        var removed = e?.RemovedItems.Count > 0 ? e.RemovedItems[0] as VpnConfig : null;
        if (!_suppressAutoSwitch && !_serviceMode
            && _status is VpnStatus.Connected or VpnStatus.Connecting
            && removed != null && !ReferenceEquals(removed, p) && removed.Id != p.Id)
        {
            Dispatcher.UIThread.Post(() => Programmatic(() => ProfilesList.SelectedItem = removed));
            Toast.Show(ToastKind.Info, Loc.T("SwitchBlocked"), Loc.T("SwitchBlockedMsg"));
            return;
        }

        // Show THIS profile's log (separate per-profile buffers). In service mode the box
        // holds the daemon's single log, so leave it be.
        _logs.SetTarget(LogKey(_activeProfile ?? p));
        if (!_serviceMode) _logView.Flush();
        // Persist the pick so the next launch restores it (5.1). Skip the screenshot verb
        // and redundant writes when the Id is unchanged.
        if (!App.ShotMode && AppSettings.Current.LastProfile != p.Id)
        {
            AppSettings.Current.LastProfile = p.Id;
            AppSettings.Current.Save();
        }
        // Disconnected: just reflect the endpoint (status text is owned by OnStatus once up).
        if (_status is VpnStatus.Disconnected) { DetailText.Text = p.Endpoint; return; }
        // Programmatic changes, service mode, and re-picking the running profile don't switch.
        if (_suppressAutoSwitch || _serviceMode || _activeProfile == null) return;
        if (ReferenceEquals(_activeProfile, p) || _activeProfile.Id == p.Id) return;
        // Error: the tunnel is down but its reconnect loop may still be alive, and picking
        // another profile is a normal way to recover — keep the restart-on-switch behavior.
        LogClear();
        // Restart off the UI thread: Start()->Stop() now fully joins the previous attempt
        // (a full-tunnel teardown can take a few seconds), so run it async to avoid freezing
        // the UI and to serialize with any in-flight switch (VpnTunnelBase._lifecycleLock).
        await StartTunnel(p);
    }

    private async void OnImport(object? sender, RoutedEventArgs e)
    {
        var text = await InputDialog.ShowAsync(this, Loc.T("ImportTitle"), Loc.T("ImportPrompt"), "", multiline: true);
        if (string.IsNullOrWhiteSpace(text)) return;
        try
        {
            // Parse detects the format and names the retired one, so the brace case
            // reports "JSON is no longer read" instead of an INI syntax error.
            var cfg = VpnConfig.Parse(text);
            // IMPORT boundary: run the semantic checks that `FromIni` deliberately
            // skips (it stays lenient so the editor can open a broken profile). A
            // pasted profile is exactly as untrusted as a scanned link — without this,
            // a config Android and iOS reject imported cleanly here.
            // (Audit 2026-08-04, H-07.)
            cfg.Validate(platformCapabilities: false);
            cfg.Name ??= cfg.ServerAddress;
            await PersistAndSelect(cfg);
        }
        catch (Exception ex)
        {
            await Dialogs.InfoAsync(this, Loc.F("ImportError", ex.Message), Loc.T("ImportTitle"));
        }
    }

    private async void OnNew(object? sender, RoutedEventArgs e)
    {
        var cfg = await ConfigEditorWindow.ShowAsync(this, null);
        if (cfg == null) return;
        await PersistAndSelect(cfg);
    }

    // Per-card "⋯" menu: Edit / Duplicate / Share-QR / Delete (built in code).
    private void OnKebab(object? sender, RoutedEventArgs e)
    {
        if (sender is not Button b || b.DataContext is not VpnConfig p) return;
        var flyout = new MenuFlyout();
        void Item(string key, Action act)
        {
            var mi = new MenuItem { Header = Loc.T(key) };
            mi.Click += (_, _) => act();
            flyout.Items.Add(mi);
        }
        Item("Edit", () => _ = EditProfile(p));
        Item("Duplicate", () => _ = DuplicateProfile(p));
        Item("ShareQr", () => _ = ShareProfile(p));
        flyout.Items.Add(new Separator());
        Item("Delete", () => _ = DeleteProfile(p));
        flyout.ShowAt(b);
    }

    private async Task ShareProfile(VpnConfig profile)
    {
        try { await QrShareWindow.ShowAsync(this, profile); }
        catch (Exception error) { await Dialogs.InfoAsync(this, error.Message, "Qeli"); }
    }

    private async Task DuplicateProfile(VpnConfig p)
    {
        var copy = p.Clone();
        copy.Name = p.DisplayName + Loc.T("CopySuffix");
        await PersistAndSelect(copy);
    }

    /// <summary>True when <paramref name="p"/> is the profile the tunnel is currently
    /// running (matched by stable Id, since editing replaces the object). Used so a
    /// delete/edit of the live profile stops/restarts the tunnel instead of leaving its
    /// reconnect loop hammering the now-stale server IP.</summary>
    private bool IsRunning(VpnConfig p) =>
        _activeProfile != null &&
        _tunnel.IsRunning &&
        (ReferenceEquals(_activeProfile, p) || _activeProfile.Id == p.Id);

    private async Task<bool> StartTunnel(VpnConfig profile)
    {
        _logs.SetTarget(LogKey(profile)); // Startup can emit logs before Start returns.
        bool started = await Task.Run(() => _tunnel.Start(profile));
        if (started)
        {
            SetActiveProfile(profile);
        }
        else if (!_tunnel.IsRunning)
        {
            SetActiveProfile(null);
        }
        return started;
    }

    private async Task EditProfile(VpnConfig p)
    {
        long openedAtRevision = _profileRevision;
        var edited = await ConfigEditorWindow.ShowAsync(this, p);
        if (edited == null) return;
        if (_profileRevision != openedAtRevision)
        {
            await Dialogs.InfoAsync(this, Loc.T("ProfileListChanged"), "Qeli");
            return;
        }
        bool wasRunning = IsRunning(p);
        if (wasRunning && !_serviceMode)
        {
            try
            {
                await Task.Run(_tunnel.Stop);
                SetActiveProfile(null);
            }
            catch (Exception error)
            {
                // Do not persist a replacement while the old reconnect loop still owns the
                // tunnel. The editor result can safely be discarded and retried.
                await Dialogs.InfoAsync(this, error.Message, "Qeli");
                return;
            }
        }
        // The replace + ApplyFilter + reselect all raise SelectionChanged; suppress so they
        // don't restart the tunnel — the wasRunning branch below owns the restart (and only
        // when the LIVE profile was the one edited).
        if (_profileRevision != openedAtRevision)
        {
            await Dialogs.InfoAsync(this, Loc.T("ProfileListChanged"), "Qeli");
            if (wasRunning && !_serviceMode && !_tunnel.IsRunning && _profiles.Contains(p))
                await StartTunnel(p);
            return;
        }
        int idx = _profiles.IndexOf(p);
        if (idx < 0) return;
        var updated = _profiles.ToList();
        updated[idx] = edited;
        try { ProfileStore.Save(updated); }
        catch (Exception error)
        {
            await Dialogs.InfoAsync(this, error.Message, "Qeli");
            if (wasRunning && !_serviceMode) await StartTunnel(p);
            return;
        }
        _profileRevision++;
        Programmatic(() =>
        {
            _profiles[idx] = edited;
            ApplyFilter();
            ProfilesList.SelectedItem = edited;
        });
        CheckReachability(edited);
        // If we just edited the live profile (e.g. changed the server IP), the running
        // tunnel is still on the OLD config — restart it on the edited one so the change
        // takes effect instead of the reconnect loop retrying the stale endpoint.
        if (wasRunning && !_serviceMode)
        {
            LogClear();
            await StartTunnel(edited);
        }
    }

    private async Task DeleteProfile(VpnConfig p)
    {
        long openedAtRevision = _profileRevision;
        if (!await Dialogs.ConfirmAsync(this, Loc.F("DeleteConfirm", p.DisplayName), Loc.T("DeleteTitle"))) return;
        if (_profileRevision != openedAtRevision)
        {
            await Dialogs.InfoAsync(this, Loc.T("ProfileListChanged"), "Qeli");
            return;
        }
        // Tear down the tunnel FIRST if we're deleting the profile it's running on —
        // otherwise its reconnect loop (owned by the tunnel, not the list) keeps trying
        // the deleted server's IP long after the profile is gone.
        bool wasRunning = IsRunning(p);
        if (wasRunning && !_serviceMode)
        {
            try
            {
                await Task.Run(_tunnel.Stop);
                SetActiveProfile(null);
            }
            catch (Exception error)
            {
                // Deleting the profile while its reconnect loop survived would orphan that
                // loop with no UI object capable of identifying or stopping it.
                await Dialogs.InfoAsync(this, error.Message, "Qeli");
                return;
            }
        }
        // Removing the selected item + ApplyFilter shift the selection → SelectionChanged;
        // suppress so a delete of a NON-running profile while connected doesn't restart onto
        // whatever becomes selected. The running-profile case is handled above.
        if (_profileRevision != openedAtRevision)
        {
            await Dialogs.InfoAsync(this, Loc.T("ProfileListChanged"), "Qeli");
            if (wasRunning && !_serviceMode && !_tunnel.IsRunning && _profiles.Contains(p))
                await StartTunnel(p);
            return;
        }
        if (!_profiles.Contains(p)) return;
        try { ProfileStore.Save(_profiles.Where(item => !ReferenceEquals(item, p)).ToList()); }
        catch (Exception error)
        {
            await Dialogs.InfoAsync(this, error.Message, "Qeli");
            if (wasRunning && !_serviceMode) await StartTunnel(p);
            return;
        }
        _profileRevision++;
        _logs.Clear(LogKey(p)); // Deleted profiles must not retain their old buffers.
        Programmatic(() =>
        {
            _profiles.Remove(p);
            ApplyFilter();
        });
        _logs.SetTarget(LogKey(_activeProfile ?? Selected));
        UpdateEmptyHint();
    }

    // ── server reachability probe ────────────────────────────────────────────────
    private const int MinimumProbeIntervalSeconds = 10;
    private static readonly TimeSpan ReachabilitySweepCooldown =
        TimeSpan.FromSeconds(MinimumProbeIntervalSeconds);
    private DateTime _lastReachAll = DateTime.MinValue;
    private bool _reachPending;
    private DispatcherTimer? _probeTimer;
    private long _nextReachabilityGeneration;
    private readonly Dictionary<VpnConfig, long> _profileReachabilityGeneration = new();

    /// <summary>(Re)configure the auto-poll timer from settings. Auto off → no timer
    /// (reachability is then updated only by the manual "check" button / dot click).</summary>
    private void ConfigureProbeTimer()
    {
        _probeTimer ??= new DispatcherTimer();
        _probeTimer.Stop();
        _probeTimer.Tick -= OnProbeTick;
        var s = QeliMac.Model.AppSettings.Current;
        if (!s.ProbeReachability) return;
        _probeTimer.Interval = TimeSpan.FromSeconds(
            Math.Clamp(s.ProbeIntervalSecs, MinimumProbeIntervalSeconds, 3600));
        _probeTimer.Tick += OnProbeTick;
        _probeTimer.Start();
    }
    private void OnProbeTick(object? sender, EventArgs e) => CheckReachabilityAll();

    // Manual reachability checks (work even when auto-poll is off): the header refresh
    // button probes every profile; clicking a profile's status dot re-probes just it.
    private void OnProbeAll(object? sender, RoutedEventArgs e) => CheckReachabilityAll(manual: true);
    private void OnProbeOne(object? sender, Avalonia.Input.PointerReleasedEventArgs e)
    {
        if ((sender as Control)?.DataContext is VpnConfig p)
            CheckReachability(p, manual: true);
    }

    // manual=true: an explicit user action — probe even when auto-poll is off, and bypass
    // the debounce. Both paths still skip while the tunnel is up (the result would be moot).
    private async void CheckReachabilityAll(bool manual = false)
    {
        // Auto-poll off: don't auto-probe, and DON'T wipe the dots — a manual "check" result
        // must survive, and connecting fires an internal Disconnected → this method, which
        // otherwise reset every dot to grey. Dots default to Unknown (grey) until a manual
        // check; the distinctive hybrid-PQ ClientHello per profile is opt-in via that action.
        if (!manual && !QeliMac.Model.AppSettings.Current.ProbeReachability) return;
        if (_status is VpnStatus.Connected or VpnStatus.Connecting) return;
        if (!manual)
        {
            // Debounce auto/event sweeps: each opens one connection PER profile; firing on
            // every disconnect / churn floods the server's per-IP new-session rate limit
            // (dots go falsely red AND a real connect right after is throttled). Cap to one
            // sweep per minimum configured interval; a call inside the cooldown is coalesced.
            var since = DateTime.UtcNow - _lastReachAll;
            if (since < ReachabilitySweepCooldown)
            {
                if (_reachPending) return;
                _reachPending = true;
                try { await Task.Delay(ReachabilitySweepCooldown - since); }
                finally { _reachPending = false; }
                if (!QeliMac.Model.AppSettings.Current.ProbeReachability
                    || _status is VpnStatus.Connected or VpnStatus.Connecting) return;
            }
        }
        _lastReachAll = DateTime.UtcNow;
        foreach (var p in _profiles.ToList()) CheckReachability(p, manual);
    }

    private void CheckReachability(VpnConfig p, bool manual = false)
    {
        // Auto-poll off: leave the dot as-is (default Unknown / last manual result), don't wipe it.
        if (!manual && !QeliMac.Model.AppSettings.Current.ProbeReachability) return;
        if (_status is VpnStatus.Connected or VpnStatus.Connecting) return;
        var generation = ++_nextReachabilityGeneration;
        _profileReachabilityGeneration[p] = generation;
        p.Reachability = ProfileReachability.Checking;
        _ = Task.Run(async () =>
        {
            bool ok;
            int ms;
            if (p.IsUdp)
            {
                int nativeLatency = 0;
                ok = await Task.Run(() => NativeTransportDiagnostics.TryUdpProbe(
                    p.ToIni(), 1500, out nativeLatency));
                ms = nativeLatency;
            }
            else
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                ok = await TcpProbeAsync(p.ServerAddress, p.Port, 3000);
                sw.Stop();
                ms = (int)sw.ElapsedMilliseconds;
            }
            Dispatcher.UIThread.Post(() =>
            {
                if (_status is VpnStatus.Connected or VpnStatus.Connecting
                    || !_profileReachabilityGeneration.TryGetValue(p, out var current)
                    || current != generation)
                    return;
                _profileReachabilityGeneration.Remove(p);
                if (!_profiles.Contains(p)) return;
                p.LatencyMs = ok ? ms : null;
                p.Reachability = ok ? ProfileReachability.Reachable : ProfileReachability.Unreachable;
            });
        });
    }

    private static async Task<bool> TcpProbeAsync(string host, int port, int timeoutMs)
    {
        try
        {
            using var client = new TcpClient();
            var connect = client.ConnectAsync(host, port);
            var done = await Task.WhenAny(connect, Task.Delay(timeoutMs));
            return done == connect && client.Connected;
        }
        catch { return false; }
    }

    // ── live stats: speed tiles, session, addresses and throughput graph ─────────
    private void StartStatsTimer()
    {
        _statsTimer ??= new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _statsTimer.Tick -= StatsTick;
        _statsTimer.Tick += StatsTick;
        _statsTimer.Start();
        StatsTick(null, EventArgs.Empty);
    }

    private void StopStatsTimer()
    {
        _statsTimer?.Stop();
        _tunnelStats.History.Pause();
        ResetTiles();
    }

    private void ResetTiles()
    {
        _lastStats = null;
        if (CanRenderUi) RenderStats(null);
        else RenderAddresses(DesktopTunnelAddresses.Empty);
    }

    private void StatsTick(object? sender, EventArgs e)
    {
        if (_exiting || _status != VpnStatus.Connected) return;
        _lastStats = _serviceMode
            ? _tunnelStats.ObserveService(_svc, DateTime.UtcNow)
            : _tunnelStats.ObserveLocal(Environment.TickCount64, _tunnel.BytesUp, _tunnel.BytesDown,
                _tunnel.ConnectedSince, _tunnel.TunnelAddresses);
        // For a hidden window keep collecting bounded samples, without layout/drawing.
        if (CanRenderUi) RenderStats(_lastStats);
    }

    internal void RenderStats(TunnelStats.Frame? stats)
    {
        DownVal.Text = stats?.Rate is { } rate ? FormatRate((long)rate.Down) : "—";
        UpVal.Text = stats?.Rate is { } upRate ? FormatRate((long)upRate.Up) : "—";
        SessionVal.Text = stats?.Since is DateTime t ? FormatDuration(DateTime.Now - t) : "—";
        TotalDownVal.Text = stats is { } down ? Loc.F("StatTotal", FormatBytes(down.Down)) : "—";
        TotalUpVal.Text = stats is { } up ? Loc.F("StatTotal", FormatBytes(up.Up)) : "—";
        SessionSubVal.Text = stats?.Since is DateTime s ? Loc.F("StatSince", s.ToString("HH:mm")) : "";
        IpSubVal.Text = stats is null ? "" : Selected?.WireMode ?? "";
        RenderAddresses(stats?.Addresses ?? DesktopTunnelAddresses.Empty);
        TrafficGraph.Update(_tunnelStats.History.Samples);
        TrafficScale.Text = TrafficGraph.Maximum == 0 ? "—" : FormatRate((long)TrafficGraph.Maximum);
    }

    private void RenderAddresses(DesktopTunnelAddresses addresses)
    {
        Set(IpVal, CopyIpv4, addresses.Ipv4);
        Set(Ip6Val, CopyIpv6, addresses.Ipv6);

        static void Set(TextBlock label, Button copy, string? address)
        {
            label.Text = address ?? "—";
            ToolTip.SetTip(label, address);
            copy.IsEnabled = address is not null;
        }
    }

    private async void OnCopyIp(object? sender, RoutedEventArgs e)
    {
        if (_status != VpnStatus.Connected || _exiting || Clipboard is not { } clipboard) return;
        var addresses = _serviceMode
            ? TunnelStats.FreshConnectedService(_svc, DateTime.UtcNow)?.Addresses
            : _tunnel.TunnelAddresses;
        if (addresses is null) return;
        bool ipv6 = ReferenceEquals(sender, CopyIpv6);
        if (ipv6 ? addresses.Ipv6 != Ip6Val.Text : addresses.Ipv4 != IpVal.Text) return;
        try { await CopyAddressAsync(clipboard, addresses, ipv6); }
        catch (Exception error) { OnLog($"Cannot copy IP: {error.Message}"); }
    }

    internal static Task CopyAddressAsync(IClipboard clipboard, DesktopTunnelAddresses addresses, bool ipv6)
        => (ipv6 ? addresses.Ipv6 : addresses.Ipv4) is { } address
            ? clipboard.SetTextAsync(address) : Task.CompletedTask;

    private static string FormatRate(long bytesPerSec)
    {
        if (bytesPerSec < 0) bytesPerSec = 0;
        if (bytesPerSec >= 1024 * 1024) return $"{bytesPerSec / (1024.0 * 1024.0):0.0} MB/s";
        if (bytesPerSec >= 1024) return $"{bytesPerSec / 1024.0:0.0} KB/s";
        return $"{bytesPerSec} B/s";
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 0) bytes = 0;
        if (bytes >= 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024 * 1024):0.00} GB";
        if (bytes >= 1024 * 1024) return $"{bytes / (1024.0 * 1024):0.0} MB";
        if (bytes >= 1024) return $"{bytes / 1024.0:0.0} KB";
        return $"{bytes} B";
    }

    private static string FormatDuration(TimeSpan ts) => ts.TotalHours >= 1
        ? $"{(int)ts.TotalHours}:{ts.Minutes:00}:{ts.Seconds:00}"
        : $"{ts.Minutes:00}:{ts.Seconds:00}";

    private async Task PersistAndSelect(VpnConfig cfg)
    {
        // Persist the proposed list before changing the visible collection.
        try { ProfileStore.Save(_profiles.Append(cfg)); }
        catch (Exception error)
        {
            await Dialogs.InfoAsync(this, error.Message, "Qeli");
            return;
        }
        _profileRevision++;
        // New/imported/duplicated profile: select it but don't hijack a live tunnel.
        Programmatic(() =>
        {
            _profiles.Add(cfg);
            ApplyFilter();
            ProfilesList.SelectedItem = cfg;
        });
        UpdateEmptyHint();
        CheckReachability(cfg);
    }

    // ── connect/disconnect ───────────────────────────────────────────────────────
    private void OnConnectToggle(object? sender, RoutedEventArgs e) => ToggleConnection();

    private bool _toggleBusy;
    private async void ToggleConnection()
    {
        // Debounce re-entrant taps + run the blocking Start/Stop off the UI thread, so a
        // rapid double-tap can't disconnect-then-reconnect and the window can't freeze
        // (parity with qeli-win's fix).
        //
        // The guard covers the DAEMON path too. It used to sit after the `_serviceMode`
        // branch had already returned, so in daemon mode there was no debounce at all —
        // and that path is the slow one: an admin prompt, an elevated helper, a launchctl
        // bootstrap and then a second or more before the daemon publishes a status the UI
        // can see. Every tap during that window started ANOTHER privileged helper, and the
        // queued ones then collided with the run already in flight. Disabling the button
        // for the duration also gives the feedback whose absence invited the extra taps.
        if (_toggleBusy) return;
        _toggleBusy = true;
        _statusAtToggle = _status;
        ConnectBtn.IsEnabled = false;
        try
        {
            if (_serviceMode) { await ToggleService(); return; }
            if (_tunnel.IsRunning)
            {
                try
                {
                    await Task.Run(_tunnel.Stop);
                    SetActiveProfile(null);
                }
                catch (Exception error)
                {
                    await Dialogs.InfoAsync(this, error.Message, "Qeli");
                }
                return;
            }
            var p = Selected;
            if (p == null) return;

            if (p.UsesAppFilter)
                await Task.Run(PerAppController.PrepareInstallation);

            // The data plane (utun + routes) needs root, exactly as qeli-win needs admin.
            if (geteuid() != 0)
            {
                await Dialogs.InfoAsync(this, Loc.T("NeedRoot"), "Qeli");
                return;
            }

            LogClear();
            await StartTunnel(p);
        }
        finally
        {
            _toggleBusy = false;
            // Same rule the profile-selection handler uses: enabled in daemon mode, or when
            // a profile is selected.
            ConnectBtn.IsEnabled = _serviceMode || Selected != null;
        }
    }
}
