using System.Reflection;
using System.Windows;
using System.Windows.Documents;
using System.Windows.Navigation;
using Qeli.Shared;

namespace QeliWin;

public partial class AboutWindow : Window
{
    public AboutWindow(Window owner)
    {
        InitializeComponent();
        Owner = owner;
        Icon = owner.Icon;
        LogoImage.Source = Ui.Png(Branding.AppIconPng(96));
        VersionLabel.Text = Loc.F("AboutVersion", AppVersion());
    }

    public static string AppVersion()
    {
        var v = Assembly.GetExecutingAssembly().GetName().Version;
        return v == null ? "—" : $"{v.Major}.{v.Minor}.{v.Build}";
    }

    private void OnOk(object sender, RoutedEventArgs e) => Close();
    private void OnLicenses(object sender, RoutedEventArgs e) => new LicensesWindow(this).ShowDialog();

    /// <summary>Check through the same active tunnel policy used by automatic checks.</summary>
    private async void OnCheckUpdates(object sender, RoutedEventArgs e)
    {
        if (Owner is not MainWindow mw || mw.TryCheckForUpdates() is not { } check)
        {
            ShowStatus(Loc.T("UpdateCheckConnect"));
            return;
        }

        CheckUpdatesBtn.IsEnabled = false;
        ShowStatus(Loc.T("UpdateChecking"));
        var info = await check;
        CheckUpdatesBtn.IsEnabled = true;

        if (info == null) ShowStatus(Loc.T("UpdateCheckFailed"));
        else if (info.IsNewer)
        {
            ShowUpdateLink(info);
            mw.ShowUpdateAvailable(info); // also light up the persistent banner on the main window
        }
        else ShowStatus(Loc.T("UpToDate"));
    }

    private void ShowStatus(string text)
    {
        UpdateStatus.Inlines.Clear();
        UpdateStatus.Text = text;
        UpdateStatus.Visibility = Visibility.Visible;
    }

    private void ShowUpdateLink(UpdateInfo info)
    {
        UpdateStatus.Inlines.Clear();
        var link = new Hyperlink(new Run(Loc.F("UpdateAvailable", info.LatestVersion)))
        {
            NavigateUri = new System.Uri(info.ReleaseUrl),
            ToolTip = Loc.T("UpdateOpenPage"),
        };
        link.RequestNavigate += OnNavigate;
        UpdateStatus.Inlines.Add(link);
        UpdateStatus.Visibility = Visibility.Visible;
    }

    private void OnNavigate(object sender, RequestNavigateEventArgs e)
    {
        MainWindow.OpenUrl(e.Uri.ToString());
        e.Handled = true;
    }
}
