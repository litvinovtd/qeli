using System.Text.Json;

namespace Qeli.Shared;

/// <summary>Result of a successful update check.</summary>
/// <param name="LatestVersion">Normalized latest release version, e.g. "0.7.6".</param>
/// <param name="ReleaseUrl">Human release page (release.html_url) to open in a browser.</param>
/// <param name="IsNewer">True if <see cref="LatestVersion"/> is strictly newer than the caller's current version.</param>
public sealed record UpdateInfo(string LatestVersion, string ReleaseUrl, bool IsNewer);

/// <summary>
/// Opt-in "check for updates" for the C# GUI clients (qeli-win, qeli-mac).
///
/// PRIVACY (this is a censorship-resistance VPN — see the published Privacy policy §2.1/§2.2
/// and THREAT-MODEL): the check is NEVER run unless the caller explicitly enables it and only
/// while the tunnel is UP (so the request and the real client IP travel INSIDE the tunnel).
/// The request is a bare, unauthenticated GET of PUBLIC release metadata with a GENERIC
/// User-Agent — it sends NO version, device id, OS or any identifying parameter; version
/// comparison happens locally. It is notification-only: it returns the latest version and the
/// release page URL; it NEVER downloads or installs anything.
///
/// Endpoint is the releases LIST (not /releases/latest, which silently skips pre-releases —
/// and every qeli release so far is a pre-release), mirroring install-qeli-server.sh.
/// Any error / timeout / rate-limit (GitHub allows 60 req/h/IP unauthenticated) fails soft to
/// null so the UI simply shows nothing.
/// </summary>
public static class UpdateChecker
{
    // Public release metadata for the project. No token, no auth.
    private const string ReleasesUrl = "https://api.github.com/repos/litvinovtd/qeli/releases";
    private const string ReleasesPage = "https://github.com/litvinovtd/qeli/releases";

    // GitHub 403s a request with no User-Agent, but a qeli-branded UA hitting api.github.com
    // is itself a "this host runs qeli" fingerprint — so send a generic, non-identifying value.
    private const string GenericUserAgent = "Mozilla/5.0";

    private static readonly System.TimeSpan Timeout = System.TimeSpan.FromSeconds(10);
    internal const int MaximumMetadataBytes = 1024 * 1024;

    /// <summary>Fetch the newest non-draft release and compare it to <paramref name="currentVersion"/>.
    /// Returns null on any failure (fail-soft) — the caller treats null as "no update info".
    /// Called by the active desktop update session after route policy admission.</summary>
    internal static async Task<UpdateInfo?> CheckAsync(string currentVersion, CancellationToken ct)
    {
        try
        {
            // UseProxy=false: deterministic behaviour regardless of any configured system proxy,
            // so the request follows the OS route table (i.e. the tunnel) and nothing else.
            using var handler = new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false };
            using var http = new HttpClient(handler) { Timeout = Timeout };
            // ResponseHeadersRead ends HttpClient.Timeout at the headers. Keep a single
            // deadline through the body too, so a stalled feed cannot outlive this check.
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(Timeout);
            var requestToken = deadline.Token;

            using var req = new HttpRequestMessage(HttpMethod.Get, ReleasesUrl);
            req.Headers.TryAddWithoutValidation("User-Agent", GenericUserAgent);
            req.Headers.TryAddWithoutValidation("Accept", "application/vnd.github+json");
            req.Headers.TryAddWithoutValidation("X-GitHub-Api-Version", "2022-11-28");

            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, requestToken)
                .ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return null; // incl. 403 rate-limit — fail soft

            await using var stream = await resp.Content.ReadAsStreamAsync(requestToken).ConfigureAwait(false);
            using var doc = await ReadMetadataAsync(stream, requestToken).ConfigureAwait(false);

            var latest = SelectLatest(doc.RootElement);
            if (latest is null) return null;

            var (tag, url) = latest.Value;
            var latestVer = SemVer.Normalize(tag);
            bool newer = SemVer.IsNewer(latestVer, currentVersion);
            requestToken.ThrowIfCancellationRequested();
            return new UpdateInfo(latestVer, SafeReleaseUrl(url), newer);
        }
        catch
        {
            return null; // network/parse/timeout — no update info, no user-visible error
        }
    }

    /// <summary>Read public release metadata within a fixed memory budget and deadline.</summary>
    internal static async Task<JsonDocument> ReadMetadataAsync(Stream stream, CancellationToken ct)
    {
        using var body = new MemoryStream();
        var buffer = new byte[64 * 1024];
        while (true)
        {
            // Read only one byte beyond the budget even if the remote stream never ends.
            int capacity = (int)Math.Min(buffer.Length, MaximumMetadataBytes - body.Length + 1);
            int count = await stream.ReadAsync(buffer.AsMemory(0, capacity), ct).ConfigureAwait(false);
            if (count == 0) break;
            if (body.Length + count > MaximumMetadataBytes)
                throw new InvalidDataException("Release metadata exceeds 1 MiB.");
            body.Write(buffer, 0, count);
        }
        body.Position = 0;
        return await JsonDocument.ParseAsync(body, cancellationToken: ct).ConfigureAwait(false);
    }

    /// <summary>The release URL, constrained to an https:// link on the project's own host.
    ///
    /// This value comes out of a REMOTE JSON document and both GUIs hand it to
    /// <c>Process.Start(UseShellExecute = true)</c> — which does not just open browsers. On
    /// Windows that is ShellExecute: a <c>file://</c>, UNC or <c>ms-…</c> URI launches
    /// whatever is registered for it, from a process running elevated. Returning it verbatim
    /// meant a compromised or spoofed API response chose what the elevated client executed
    /// when the user clicked "Update". Anything that is not plain https on the expected host
    /// degrades to the releases page, which is where the button was going anyway.
    /// (Audit 2026-08-04.)</summary>
    private static string SafeReleaseUrl(string? url)
    {
        if (string.IsNullOrEmpty(url)) return ReleasesPage;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u)) return ReleasesPage;
        if (!string.Equals(u.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal)) return ReleasesPage;
        if (u.IsUnc || !string.IsNullOrEmpty(u.UserInfo)) return ReleasesPage;
        // Only the host the release feed itself lives on.
        if (!Uri.TryCreate(ReleasesPage, UriKind.Absolute, out var expected)) return ReleasesPage;
        return string.Equals(u.Host, expected.Host, StringComparison.OrdinalIgnoreCase)
            ? u.AbsoluteUri
            : ReleasesPage;
    }

    /// <summary>Pure pick logic (pre-releases INCLUDED): the first array element that is not a
    /// draft, returning (tag_name, html_url). Mirrors install-qeli-server.sh's
    /// "map(select(.draft|not)) | .[0]". Returns null if the array is empty / malformed.</summary>
    private static (string tag, string? url)? SelectLatest(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Array) return null;
        foreach (var rel in root.EnumerateArray())
        {
            if (rel.ValueKind != JsonValueKind.Object) continue;
            if (rel.TryGetProperty("draft", out var d) && d.ValueKind == JsonValueKind.True) continue;
            var tag = rel.TryGetProperty("tag_name", out var t) ? t.GetString() : null;
            if (string.IsNullOrEmpty(tag)) continue;
            var url = rel.TryGetProperty("html_url", out var h) ? h.GetString() : null;
            return (tag!, url);
        }
        return null;
    }
}
