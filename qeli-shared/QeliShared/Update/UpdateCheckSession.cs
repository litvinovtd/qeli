using Qeli.Shared.Model;

namespace Qeli.Shared;

/// <summary>Owns update requests while one desktop data-plane generation is ready.</summary>
internal sealed class UpdateCheckSession
{
    private readonly object _gate = new();
    private readonly Func<string, CancellationToken, Task<UpdateInfo?>> _check;
    private CancellationTokenSource? _lifetime;
    private Task<UpdateInfo?>? _request;

    internal UpdateCheckSession(Func<string, CancellationToken, Task<UpdateInfo?>>? check = null) =>
        _check = check ?? UpdateChecker.CheckAsync;

    internal static bool AllowsNetwork(VpnConfig config, bool killSwitchEngaged, bool tunnelDns,
        bool ipv4Bypass, bool ipv6Bypass) =>
        config.IsFullTunnel && !config.UsesAppFilter && config.ExcludeRoutes.Count == 0
        && killSwitchEngaged && tunnelDns && !ipv4Bypass && !ipv6Bypass;

    // Only the data-plane thread opens and closes the session.
    internal void Open(CancellationToken connection)
    {
        lock (_gate)
            _lifetime = CancellationTokenSource.CreateLinkedTokenSource(connection);
    }

    internal Task<UpdateInfo?>? TryCheck(string version)
    {
        lock (_gate)
        {
            if (_lifetime is null || _lifetime.IsCancellationRequested) return null;
            if (_request is null || _request.IsCompleted)
            {
                var token = _lifetime.Token;
                _request = Task.Run(() => RunAsync(version, token));
            }
            return _request;
        }
    }

    internal void Close()
    {
        CancellationTokenSource? lifetime;
        Task<UpdateInfo?>? request;
        lock (_gate)
        {
            lifetime = _lifetime;
            request = _request;
            _lifetime = null;
            _request = null;
        }
        if (lifetime is null) return;
        using (lifetime)
        {
            lifetime.Cancel();
            // The checker never awaits the UI. Join it before removing routes or firewall rules.
            request?.GetAwaiter().GetResult();
        }
    }

    private async Task<UpdateInfo?> RunAsync(string version, CancellationToken token)
    {
        try
        {
            token.ThrowIfCancellationRequested();
            var info = await _check(version, token).ConfigureAwait(false);
            return token.IsCancellationRequested ? null : info;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            return null;
        }
    }
}
