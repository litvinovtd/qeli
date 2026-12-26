using Avalonia.Controls;
using Avalonia.Interactivity;
using QeliMac.Model;
using Qeli.Shared;
using Qeli.Shared.Model;

namespace QeliMac;

/// <summary>
/// Settings dialog: toasts, theme/language, launchd-daemon mode (+ its profile), and
/// login autostart / auto-connect. Persists to <see cref="AppSettings"/>; the daemon
/// install/uninstall itself is applied by MainWindow after the dialog closes.
/// Avalonia port of qeli-win's WPF SettingsWindow.
/// </summary>
public partial class SettingsWindow : Window
{
    private bool _saved;

    public SettingsWindow() => InitializeComponent();

    public SettingsWindow(Window owner, IReadOnlyList<VpnConfig> profiles) : this()
    {
        Icon = owner.Icon;
        Opened += (_, _) => FitToWorkArea();

        var s = AppSettings.Current;
        SelectByTag(LanguageBox, s.Language);
        SelectByTag(ThemeBox, s.Theme);
        SelectByTag(LogTimeBox, s.LogTimeFormat);
        SelectByTag(LogLevelBox, s.LogLevel);
        ToastsBox.IsChecked = s.ToastsEnabled;
        UpdatesBox.IsChecked = s.CheckForUpdates;
        ProbeBox.IsChecked = s.ProbeReachability;
        ProbeIntervalBox.Text = s.ProbeIntervalSecs.ToString();
        // The plist is observed state, not the user's preference. A stale LaunchDaemon left
        // by an interrupted uninstall must not silently turn ServiceEnabled back on when the
        // settings dialog is saved; ApplyServiceSettings will now remove it and verify DNS.
        ServiceBox.IsChecked = s.ServiceEnabled;
        AutoStartBox.IsChecked = s.AutoStart;
        AutoConnectBox.IsChecked = s.AutoConnect;
        StartMinBox.IsChecked = s.StartMinimized;

        // Each item carries the profile's stable Id in Tag; the visible label is DisplayName.
        // Two accounts on one server share a DisplayName but never an Id, so the saved
        // service/auto-connect selection resolves to the RIGHT one (see VpnConfig.Id).
        foreach (var p in profiles)
        {
            AutoProfileBox.Items.Add(new ComboBoxItem { Content = p.DisplayName, Tag = p.Id });
            ServiceProfileBox.Items.Add(new ComboBoxItem { Content = p.DisplayName, Tag = p.Id });
        }
        AutoProfileBox.SelectedIndex = ProfileIndex(profiles, s.AutoConnectProfile);
        ServiceProfileBox.SelectedIndex = ProfileIndex(profiles, s.ServiceProfile);

        UpdateAutoProfileEnabled();
        UpdateServiceProfileEnabled();
        UpdateProbeIntervalEnabled();
    }

    /// <summary>Returns true if the user saved changes.</summary>
    public static async Task<bool> ShowAsync(Window owner, IReadOnlyList<VpnConfig> profiles)
    {
        var w = new SettingsWindow(owner, profiles);
        await w.ShowDialog(owner);
        return w._saved;
    }

    private static int ProfileIndex(IReadOnlyList<VpnConfig> profiles, string? saved)
    {
        if (string.IsNullOrEmpty(saved)) return profiles.Count == 0 ? -1 : 0;
        var match = DesktopProfileEditor.Resolve(profiles, saved);
        for (int i = 0; i < profiles.Count; i++)
            if (ReferenceEquals(profiles[i], match)) return i;
        return -1;
    }

    private static void SelectByTag(ComboBox box, string? tag)
    {
        foreach (var o in box.Items)
            if (o is ComboBoxItem i && (i.Tag as string) == tag) { box.SelectedItem = i; return; }
        if (box.ItemCount > 0) box.SelectedIndex = 0;
    }

    private static string TagOf(ComboBox box) =>
        (box.SelectedItem as ComboBoxItem)?.Tag as string ?? "en";

    private void FitToWorkArea()
    {
        var screen = Screens.ScreenFromWindow(this) ?? Screens.Primary ?? Screens.All.FirstOrDefault();
        if (screen == null) return;
        double available = Math.Max(MinHeight, screen.WorkingArea.Height / screen.Scaling - 32);
        MaxHeight = available;
        Height = Math.Min(Height, available);
    }

    private void OnAutoConnectChanged(object? sender, RoutedEventArgs e) => UpdateAutoProfileEnabled();
    private void OnServiceChanged(object? sender, RoutedEventArgs e) => UpdateServiceProfileEnabled();
    private void OnProbeChanged(object? sender, RoutedEventArgs e) => UpdateProbeIntervalEnabled();

    private void UpdateProbeIntervalEnabled()
    {
        if (ProbeIntervalPanel == null) return;
        bool on = ProbeBox.IsChecked == true;
        ProbeIntervalPanel.IsEnabled = on;
        ProbeIntervalPanel.Opacity = on ? 1.0 : 0.45;
    }

    private void UpdateAutoProfileEnabled()
    {
        if (AutoProfilePanel == null) return;
        bool on = AutoConnectBox.IsChecked == true;
        AutoProfilePanel.IsEnabled = on;
        AutoProfilePanel.Opacity = on ? 1.0 : 0.45;
    }

    private void UpdateServiceProfileEnabled()
    {
        if (ServiceProfilePanel == null) return;
        bool on = ServiceBox.IsChecked == true;
        ServiceProfilePanel.IsEnabled = on;
        ServiceProfilePanel.Opacity = on ? 1.0 : 0.45;
    }

    private void OnCancel(object? sender, RoutedEventArgs e) => Close();

    private async void OnSave(object? sender, RoutedEventArgs e)
    {
        if ((ServiceBox.IsChecked == true && ServiceProfileBox.SelectedIndex < 0)
            || (AutoConnectBox.IsChecked == true && AutoProfileBox.SelectedIndex < 0))
        {
            await Dialogs.InfoAsync(this, Loc.T("MissingProfileReference"), Loc.T("Settings"));
            return;
        }
        var s = AppSettings.Snapshot(AppSettings.Current);
        s.Language = TagOf(LanguageBox);
        s.Theme = TagOf(ThemeBox);
        // Not TagOf(): its no-selection fallback is the language default "en",
        // which would be a nonsense timestamp format.
        s.LogTimeFormat = (LogTimeBox.SelectedItem as ComboBoxItem)?.Tag as string
            ?? Qeli.Shared.LogTime.Default;
        s.LogLevel = (LogLevelBox.SelectedItem as ComboBoxItem)?.Tag as string ?? "info";
        s.ToastsEnabled = ToastsBox.IsChecked == true;
        s.CheckForUpdates = UpdatesBox.IsChecked == true;
        s.ProbeReachability = ProbeBox.IsChecked == true;
        s.ProbeIntervalSecs = int.TryParse(ProbeIntervalBox.Text, out var iv) ? Math.Clamp(iv, 10, 3600) : 30;
        s.ServiceEnabled = ServiceBox.IsChecked == true;
        s.ServiceProfile = (ServiceProfileBox.SelectedItem as ComboBoxItem)?.Tag as string;
        s.AutoStart = AutoStartBox.IsChecked == true;
        s.AutoConnect = AutoConnectBox.IsChecked == true;
        s.AutoConnectProfile = (AutoProfileBox.SelectedItem as ComboBoxItem)?.Tag as string;
        s.StartMinimized = StartMinBox.IsChecked == true;
        try { s.Save(); }
        catch (Exception error)
        {
            await Dialogs.InfoAsync(this, error.Message, Loc.T("Settings"));
            return;
        }

        Loc.SetLanguage(s.Language);  // live switch (updates all {l:Loc} bindings)
        ThemeManager.Apply();         // live theme switch (updates DynamicResource brushes)
        Toast.Enabled = s.ToastsEnabled;

        try { AutoStartManager.Apply(s.AutoStart); }
        catch (Exception ex)
        {
            await Dialogs.InfoAsync(this, Loc.F("AutostartError", ex.Message), Loc.T("Settings"));
        }

        _saved = true;
        Close();
    }
}
