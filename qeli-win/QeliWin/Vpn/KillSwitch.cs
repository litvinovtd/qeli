using System.Diagnostics;
using System.IO;
using System.Text;

namespace QeliWin.Vpn;

/// <summary>
/// Two-layer Windows kill-switch. The firewall default-block and qeli allow rules
/// provide crash persistence; a WinDivert kernel DROP gate enforces the same
/// physical-interface allow-list ahead of pre-existing explicit firewall Allow
/// rules, which otherwise override DefaultOutboundAction.
///
/// FAIL-SAFE: the firewall rules + default-block stay up across reconnects and are
/// lifted only on a clean Stop(). A crash closes the process-bound strict WinDivert
/// gate but leaves the firewall fallback in place until <see cref="Sweep"/> restores
/// the saved state; unrelated explicit WFP Allow rules are therefore a documented
/// residual only in that post-crash interval. To clear manually:
///   Remove-NetFirewallRule -Group qeli_ks; Set-NetFirewallProfile -All -DefaultOutboundAction Allow
///
/// REQUIRES admin (the VPN already does, for Wintun). RUNTIME-UNVERIFIED in this
/// build — exercise on a disposable Windows box before shipping, since a bug here
/// can block the machine's outbound.
/// </summary>
public static class KillSwitch
{
    private const string Group = "qeli_ks";
    private const string OwnerMarkerName = @"Global\Qeli.KillSwitch.Owner.v1";
    private const string OperationMutexName = @"Global\Qeli.KillSwitch.Operation.v1";
    private static readonly object StrictGateLock = new();
    private static readonly object OwnerLock = new();
    private static readonly RetainedDriverGates StrictGates = new();
    private static EventWaitHandle? _ownerMarker;
    private static string? _strictTunAlias;
    private static string[] _strictServers = Array.Empty<string>();
    private static string[] _strictDns = Array.Empty<string>();
    private static Dictionary<ulong, WindowsPeerScope> _strictPeers = new();
    private static bool _peerPolicyFaulted;
    private const int MaxPeerSockets = 128;

    private static string StatePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "qeli", "killswitch.state");

    /// <summary>Raise the kill-switch: allow only <paramref name="tunAlias"/>, the
    /// resolved server IP(s), DNS and DHCP; block the rest. Idempotent. Throws if the
    /// server can't be resolved (so the caller fails closed rather than locking the
    /// host out with no path to the server).</summary>
    public static void Engage(string serverAddress, string tunAlias, Action<string> log)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(tunAlias);
        var ips = ResolveIps(serverAddress);
        if (ips.Count == 0)
            throw new InvalidOperationException(
                $"kill-switch: cannot resolve server '{serverAddress}' to an IP to allow through");

        // Serialize state/firewall mutations. The separate named event remains open for the
        // complete engaged lifetime: unlike a Mutex it is not owned by an OS thread (this
        // synchronous method is normally entered and left by different async-pool threads),
        // but its kernel object still disappears automatically if the process crashes.
        using var operation = AcquireOperation();
        if (OwnerMarkerExists() || (File.Exists(StatePath) && OwnerAlive()))
            throw new InvalidOperationException(
                "kill-switch is owned by another live Qeli process; stop that tunnel first");
        if (File.Exists(StatePath))
            RestoreStaleState(log);
        AcquireOwnership();
        Dictionary<string, string>? prior = null;
        bool firewallTouched = false;
        try
        {
            // Save the current per-profile outbound actions so Disengage/Sweep can
            // restore them, BEFORE we change anything.
            prior = GetOutboundActions();
            WriteState(prior);
            // Stamp the state with THIS process's identity (pid + start-time) so the startup
            // Sweep can tell a genuine crash (owner gone) from a still-live tunnel owned by
            // ANOTHER qeli instance — a second launch must NOT sweep away an active
            // kill-switch. (C-04) The `pid=`/`start=` lines are ignored by ReadState (they are
            // not valid profile names), so the restore path is unaffected.
            // Clear any leftovers from a crashed run, then add the allow rules FIRST so
            // they already exist when the default flips to Block (no lockout window).
            // All of this runs in ONE PowerShell invocation (was ~7 process launches per
            // connect — each powershell.exe cold-start is ~100-300ms). Behaviour is
            // unchanged: the script has $ErrorActionPreference='Stop' (see Ps), so any
            // failing New-NetFirewallRule terminates the script BEFORE the default flips
            // to Block — same fail-closed guarantee as the per-command version, and
            // Remove-NetFirewallRule keeps its own -ErrorAction SilentlyContinue so a
            // missing group is still a no-op.
            var dnsServers = ResolveDnsServers();
            var script = new StringBuilder();
            script.AppendLine($"Remove-NetFirewallRule -Group '{Group}' -ErrorAction SilentlyContinue");
            foreach (var ip in ips)
                script.AppendLine($"New-NetFirewallRule -DisplayName 'qeli kill-switch: server {ip}' -Group '{Group}' " +
                   $"-Direction Outbound -RemoteAddress {ip} -Action Allow -Profile Any | Out-Null");
            // tunAlias can be a user-set config.DevNode: escape single-quotes (PowerShell
            // doubles them inside a '...' literal) so a `'` can't break out of the argument.
            script.AppendLine($"New-NetFirewallRule -DisplayName 'qeli kill-switch: tun' -Group '{Group}' " +
               $"-Direction Outbound -InterfaceAlias '{tunAlias.Replace("'", "''")}' -Action Allow -Profile Any | Out-Null");
            // DNS: scope port 53 to the system's configured resolvers, NEVER to any remote
            // address. An unrestricted `RemotePort 53` rule let every app's DNS query egress in
            // cleartext on the physical NIC during the tunnel-down window — the metadata leak the
            // kill-switch is meant to stop. DNS is still permitted on the physical path only so the
            // server hostname can be RE-RESOLVED on reconnect, so we allow it only to the resolvers
            // in use. Fail closed: no resolvers -> no rule, reconnect uses the allowed cached
            // server IP(s) above. Residual (accepted): an app querying those same resolvers still
            // leaks its query; removing that would break re-resolution while down. (client-audit LOW)
            foreach (var r in dnsServers)
            {
                script.AppendLine($"New-NetFirewallRule -DisplayName 'qeli kill-switch: dns-udp {r}' -Group '{Group}' " +
                   $"-Direction Outbound -Protocol UDP -RemotePort 53 -RemoteAddress {r} -Action Allow -Profile Any | Out-Null");
                script.AppendLine($"New-NetFirewallRule -DisplayName 'qeli kill-switch: dns-tcp {r}' -Group '{Group}' " +
                   $"-Direction Outbound -Protocol TCP -RemotePort 53 -RemoteAddress {r} -Action Allow -Profile Any | Out-Null");
            }
            script.AppendLine($"New-NetFirewallRule -DisplayName 'qeli kill-switch: dhcp' -Group '{Group}' " +
               $"-Direction Outbound -Protocol UDP -RemotePort 67 -Action Allow -Profile Any | Out-Null");
            // Now flip the default outbound action to Block — the allow rules above let
            // the permitted traffic through. Reached only if every rule above succeeded.
            script.AppendLine("Set-NetFirewallProfile -All -DefaultOutboundAction Block");
            ReplaceStrictGate(tunAlias, ips, dnsServers);
            firewallTouched = true;
            Ps(script.ToString(), critical: true);

            log($"Kill-switch ENGAGED: egress restricted to tun '{tunAlias}', {string.Join(", ", ips)}, DHCP, and " +
                $"DNS to {(dnsServers.Count > 0 ? string.Join(", ", dnsServers) : "<none — physical DNS blocked>")}. " +
                $"Stays up across reconnects; lifted only on a clean stop. A crash leaves it " +
                $"(no leak) — clear with: Remove-NetFirewallRule -Group {Group}; " +
                $"Set-NetFirewallProfile -All -DefaultOutboundAction Allow");
        }
        catch (Exception engageError)
        {
            // A timeout can happen AFTER PowerShell changed the default policy, so assuming
            // that a failed Engage left egress untouched is unsafe. Restore from the journal
            // transactionally. If restoration itself fails, keep the state file, strict gate
            // and mutex intact: losing recovery data would turn a recoverable fail-closed
            // state into a permanent host lockout.
            try
            {
                if (prior != null && firewallTouched)
                    RestoreFirewall(prior);
                CompleteRecovery(CloseStrictGate, DeleteState, ReleaseOwnership);
            }
            catch (Exception restoreError)
            {
                throw new AggregateException(
                    "kill-switch engage failed and firewall restoration also failed; " +
                    "egress remains fail-closed and the recovery state was retained",
                    engageError,
                    restoreError);
            }
            throw;
        }
    }

    /// <summary>Replace only the server-IP portion of an already engaged allowlist. New
    /// addresses are added before obsolete ones are removed, so DDNS refresh never creates
    /// a window in which neither generation can reach the server. The saved pre-qeli firewall
    /// state and every non-server rule remain untouched.</summary>
    public static void UpdateServerAddresses(
        IReadOnlyList<string> previous, IReadOnlyList<string> refreshed, Action<string> log)
    {
        using var operation = AcquireOperation();
        var oldSet = previous.ToHashSet(StringComparer.Ordinal);
        var newSet = refreshed.ToHashSet(StringComparer.Ordinal);
        if (newSet.Count == 0)
            throw new InvalidOperationException("kill-switch: refusing an empty server allowlist");

        var added = newSet.Except(oldSet).ToArray();
        var removed = oldSet.Except(newSet).ToArray();
        if (added.Length == 0 && removed.Length == 0) return;

        string oldAlias;
        string[] oldStrictServers;
        string[] oldDns;
        lock (StrictGateLock)
        {
            oldAlias = _strictTunAlias
                ?? throw new InvalidOperationException("kill-switch: strict gate has no tunnel interface");
            oldStrictServers = _strictServers.ToArray();
            oldDns = _strictDns.ToArray();
        }
        var nextDns = ResolveDnsServers();

        // Add new firewall permits while the old strict gate still blocks them, atomically
        // swap the WinDivert generation, and only then retire obsolete firewall permits.
        try
        {
            Ps(ServerRuleScript(add: added), critical: true);
            ReplaceStrictGate(oldAlias, refreshed, nextDns);
        }
        catch (Exception gateError)
        {
            try { Ps(ServerRuleScript(remove: added), critical: true); }
            catch (Exception cleanupError)
            {
                throw new AggregateException(
                    "kill-switch gate refresh failed and new firewall permits could not be removed; " +
                    "the previous strict gate remains active",
                    gateError,
                    cleanupError);
            }
            throw;
        }

        try
        {
            Ps(ServerRuleScript(remove: removed), critical: true);
        }
        catch (Exception removeError)
        {
            var rollbackErrors = new List<Exception> { removeError };
            try { ReplaceStrictGate(oldAlias, oldStrictServers, oldDns); }
            catch (Exception error) { rollbackErrors.Add(error); }
            try
            {
                // Removal may have stopped part-way through. Recreate the exact old set
                // idempotently and remove every address introduced by this transaction.
                Ps(ServerRuleScript(add: removed, remove: added, replaceAdded: true), critical: true);
            }
            catch (Exception error) { rollbackErrors.Add(error); }
            if (rollbackErrors.Count > 1)
                throw new AggregateException(
                    "kill-switch allowlist refresh failed and rollback was incomplete; " +
                    "egress remains guarded by every strict gate that could be restored",
                    rollbackErrors);
            throw;
        }
        log($"Kill-switch server allowlist refreshed: {string.Join(", ", refreshed)}");
    }

    /// <summary>Lift the kill-switch: remove our rules and restore the saved
    /// per-profile outbound actions. A failed restore remains fail-closed and retains
    /// the state journal for the next retry/startup sweep.</summary>
    public static void Disengage(Action<string>? log = null)
    {
        using var operation = AcquireOperation();
        var prior = ReadState();
        RestoreFirewall(prior);
        // Restore firewall policy first. Until that is done the kernel gate remains
        // active, so stopping the tunnel cannot create a transient egress window.
        CompleteRecovery(CloseStrictGate, DeleteState, ReleaseOwnership);
        log?.Invoke("Kill-switch disengaged (egress restored)");
    }

    /// <summary>Startup sweep: if a state file is present, a previous run crashed
    /// without lifting the kill-switch — restore egress now so the host isn't left
    /// firewalled. Call once at app start.</summary>
    public static void Sweep(Action<string>? log = null)
    {
        using var operation = AcquireOperation();
        if (!File.Exists(StatePath)) return;
        // Only a CRASHED run's kill-switch should be swept. If the state's owning process
        // is still alive, it is an active tunnel (possibly another qeli instance) — leave
        // its kill-switch engaged rather than tearing down its protection. (C-04)
        if (OwnerMarkerExists() || OwnerAlive())
        {
            log?.Invoke("Kill-switch is owned by another live qeli process — leaving it engaged");
            return;
        }
        RestoreStaleState(log);
    }

    /// <summary>Parse the owning process's pid + start-time recorded in the state file.</summary>
    private static (int pid, long start)? ReadOwner()
    {
        try
        {
            int pid = -1; long start = -1;
            foreach (var line in File.ReadAllLines(StatePath))
            {
                int i = line.IndexOf('=');
                if (i <= 0) continue;
                var k = line[..i].Trim();
                var v = line[(i + 1)..].Trim();
                if (k.Equals("pid", StringComparison.OrdinalIgnoreCase)) int.TryParse(v, out pid);
                else if (k.Equals("start", StringComparison.OrdinalIgnoreCase)) long.TryParse(v, out start);
            }
            if (pid > 0 && start >= 0) return (pid, start);
        }
        catch { }
        return null;
    }

    /// <summary>True if the state file's owning process is still running (same pid AND
    /// start-time, so a reused pid doesn't count). Legacy state without owner info is
    /// treated as crashed (swept), preserving the old behaviour for pre-upgrade files.</summary>
    private static bool OwnerAlive()
    {
        var owner = ReadOwner();
        if (owner is null) return false;
        try
        {
            using var p = Process.GetProcessById(owner.Value.pid);
            return p.StartTime.Ticks == owner.Value.start;
        }
        catch { return false; }
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    private static string ServerRuleScript(
        IEnumerable<string>? add = null,
        IEnumerable<string>? remove = null,
        bool replaceAdded = false)
    {
        var script = new StringBuilder();
        foreach (var ip in remove ?? [])
            script.AppendLine(
                $"Get-NetFirewallRule -Group '{Group}' -ErrorAction SilentlyContinue | " +
                $"Where-Object {{ $_.DisplayName -eq 'qeli kill-switch: server {ip}' }} | " +
                "Remove-NetFirewallRule -ErrorAction SilentlyContinue");
        foreach (var ip in add ?? [])
        {
            if (replaceAdded)
                script.AppendLine(
                    $"Get-NetFirewallRule -Group '{Group}' -ErrorAction SilentlyContinue | " +
                    $"Where-Object {{ $_.DisplayName -eq 'qeli kill-switch: server {ip}' }} | " +
                    "Remove-NetFirewallRule -ErrorAction SilentlyContinue");
            script.AppendLine($"New-NetFirewallRule -DisplayName 'qeli kill-switch: server {ip}' -Group '{Group}' " +
                $"-Direction Outbound -RemoteAddress {ip} -Action Allow -Profile Any | Out-Null");
        }
        return script.ToString();
    }

    private static void ReplaceStrictGate(
        string tunAlias, IEnumerable<string> servers, IEnumerable<string> dnsServers,
        Dictionary<ulong, WindowsPeerScope>? peers = null)
    {
        var nextServers = servers.ToArray();
        var nextDns = dnsServers.ToArray();
        lock (StrictGateLock)
        {
            // Open the complete immutable filter before publishing it or closing the current
            // handle. A failed Open leaves the old gate and its metadata untouched. While both
            // filters coexist they can briefly block a carrier, but cannot create a leak.
            var nextPeers = peers ?? _strictPeers;
            StrictGates.Replace(
                () => WinDivertKillSwitchGate.Open(tunAlias, nextServers, nextDns, nextPeers.Values),
                () =>
                {
                    _strictTunAlias = tunAlias;
                    _strictServers = nextServers;
                    _strictDns = nextDns;
                    _strictPeers = nextPeers;
                });
        }
    }

    internal static int ApplyPeerPermit(ulong id, bool add, WindowsPeerScope scope)
    {
        using var operation = AcquireOperation();
        string? tunnelAlias;
        string[] servers, resolvers;
        Dictionary<ulong, WindowsPeerScope> next;
        lock (StrictGateLock)
        {
            tunnelAlias = _strictTunAlias;
            if (tunnelAlias == null)
                return add ? 1 : 0;
            if (add && (_peerPolicyFaulted || _strictPeers.ContainsKey(id)
                || _strictPeers.Count >= MaxPeerSockets))
                return 1;
            servers = _strictServers;
            resolvers = _strictDns;
            next = new(_strictPeers);
        }

        try
        {
            if (add)
            {
                string? program = Environment.ProcessPath;
                if (program == null || Path.GetFileName(program).Equals("dotnet.exe",
                    StringComparison.OrdinalIgnoreCase))
                    return 1;
                string alias = scope.ResolveInterface(tunnelAlias);
                // The old gate still blocks the new ports while the Windows
                // Firewall records the narrower, application-scoped rules.
                next.Add(id, scope);
                // WinDivert has a filter complexity budget. A full table is a
                // clean refusal; leave the active rules and other peers alone.
                if (!WinDivertKillSwitchGate.CanInstallPeerFilter(tunnelAlias, servers, resolvers, next.Values))
                    return 1;
                Ps(scope.AddRules(id, Group, program, alias), critical: true);
                ReplaceStrictGate(tunnelAlias, servers, resolvers, next);
            }
            else
            {
                // Install the stricter kernel gate before releasing the port.
                // Replacing also drains any retained gate after a failed close.
                next.Remove(id);
                ReplaceStrictGate(tunnelAlias, servers, resolvers, next);
                Ps(WindowsPeerScope.RemoveRules(id, Group), critical: true);
            }
            return 0;
        }
        catch
        {
            lock (StrictGateLock) _peerPolicyFaulted = true;
            throw;
        }
    }

    private static void CloseStrictGate()
    {
        lock (StrictGateLock)
        {
            StrictGates.Close();
            _strictTunAlias = null;
            _strictServers = Array.Empty<string>();
            _strictDns = Array.Empty<string>();
            _strictPeers = new();
            _peerPolicyFaulted = false;
        }
    }

    internal static void CompleteRecovery(Action closeGates, Action deleteJournal, Action releaseOwner)
    {
        closeGates();
        deleteJournal();
        releaseOwner();
    }

    private static void AcquireOwnership()
    {
        lock (OwnerLock)
        {
            if (_ownerMarker != null)
                throw new InvalidOperationException(
                    "kill-switch is already engaged by another tunnel in this Qeli process");

            var marker = new EventWaitHandle(
                initialState: false,
                EventResetMode.ManualReset,
                OwnerMarkerName,
                out bool createdNew);
            if (!createdNew)
            {
                marker.Dispose();
                throw new InvalidOperationException(
                    "kill-switch is owned by another live Qeli process; stop that tunnel first");
            }
            _ownerMarker = marker;
        }
    }

    private static void ReleaseOwnership()
    {
        lock (OwnerLock)
        {
            _ownerMarker?.Dispose();
            _ownerMarker = null;
        }
    }

    private static bool OwnerMarkerExists()
    {
        if (!EventWaitHandle.TryOpenExisting(OwnerMarkerName, out var marker)) return false;
        marker.Dispose();
        return true;
    }

    private sealed class OperationLease(Mutex mutex) : IDisposable
    {
        private Mutex? _mutex = mutex;

        public void Dispose()
        {
            var current = Interlocked.Exchange(ref _mutex, null);
            if (current == null) return;
            try { current.ReleaseMutex(); }
            finally { current.Dispose(); }
        }
    }

    private static OperationLease AcquireOperation()
    {
        var mutex = new Mutex(initiallyOwned: false, OperationMutexName);
        bool acquired;
        try { acquired = mutex.WaitOne(TimeSpan.FromSeconds(30)); }
        catch (AbandonedMutexException) { acquired = true; }
        catch
        {
            mutex.Dispose();
            throw;
        }
        if (!acquired)
        {
            mutex.Dispose();
            throw new TimeoutException(
                "kill-switch: timed out waiting for another firewall operation to finish");
        }
        return new OperationLease(mutex);
    }

    private static void WriteState(IReadOnlyDictionary<string, string> prior)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(StatePath)!);
        var self = Process.GetCurrentProcess();
        var stateLines = new List<string> { $"pid={self.Id}", $"start={self.StartTime.Ticks}" };
        stateLines.AddRange(prior.Select(kv => $"{kv.Key}={kv.Value}"));
        string temp = StatePath + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var writer = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)))
            {
                writer.Write(string.Join("\n", stateLines));
                writer.Flush();
                stream.Flush(flushToDisk: true);
            }
            File.Move(temp, StatePath, overwrite: true);
        }
        catch
        {
            try { File.Delete(temp); } catch { }
            throw;
        }
    }

    private static void RestoreFirewall(IReadOnlyDictionary<string, string> prior) =>
        Ps(BuildRestoreScript(prior), critical: true);

    private static void RestoreStaleState(Action<string>? log)
    {
        log?.Invoke("Found a stale kill-switch from a crashed run — restoring egress");
        RestoreFirewall(ReadState());
        DeleteState();
        log?.Invoke("Stale kill-switch restored");
    }

    internal static string BuildRestoreScriptForTest(IReadOnlyDictionary<string, string> prior) =>
        BuildRestoreScript(prior);
    internal static string ServerRuleScriptForTest(
        IEnumerable<string>? add = null, IEnumerable<string>? remove = null) =>
        ServerRuleScript(add, remove);


    private static string BuildRestoreScript(IReadOnlyDictionary<string, string> prior)
    {
        var script = new StringBuilder();
        foreach (string profile in new[] { "Domain", "Private", "Public" })
        {
            string action = prior.TryGetValue(profile, out var saved) ? saved : "NotConfigured";
            script.AppendLine(
                $"Set-NetFirewallProfile -Name {profile} -DefaultOutboundAction {action}");
        }
        // Remove our allow rules only after every profile default has been restored. If any
        // Set command fails, ErrorActionPreference=Stop leaves both the strict gate and the
        // rules in place and Ps throws; Disengage therefore cannot report false success.
        script.AppendLine($"Remove-NetFirewallRule -Group '{Group}' -ErrorAction SilentlyContinue");
        return script.ToString();
    }

    private static void DeleteState() => File.Delete(StatePath);

    private static Dictionary<string, string> GetOutboundActions()
    {
        var outp = Ps(
            "Get-NetFirewallProfile -All | ForEach-Object { \"$($_.Name)=$($_.DefaultOutboundAction)\" }",
            critical: true);
        var d = new Dictionary<string, string>();
        foreach (var raw in outp.Split('\n'))
        {
            var t = raw.Trim();
            int i = t.IndexOf('=');
            if (i <= 0) continue;
            var name = t[..i].Trim();
            var act = t[(i + 1)..].Trim();
            // Preserve the ACTUAL prior value (NotConfigured/Allow/Block): coercing
            // NotConfigured → an explicit Allow would weaken a pre-existing firewall
            // posture on restore. Only an unknown value falls back to the safe Allow. (C-05)
            if (act.Equals("Block", StringComparison.OrdinalIgnoreCase)) act = "Block";
            else if (act.Equals("NotConfigured", StringComparison.OrdinalIgnoreCase)) act = "NotConfigured";
            else act = "Allow";
            if (name.Length > 0) d[name] = act;
        }
        foreach (string profile in new[] { "Domain", "Private", "Public" })
            if (!d.ContainsKey(profile))
                throw new InvalidOperationException(
                    $"kill-switch: could not read the current {profile} firewall profile action");
        return d;
    }

    /// <summary>
    /// Read the saved per-profile outbound actions, accepting ONLY the values
    /// Windows can actually have.
    /// </summary>
    /// <remarks>
    /// This file lives in %LOCALAPPDATA% — writable by the user and by anything
    /// running as them — and its contents are interpolated into a PowerShell script
    /// that runs from an elevated process at startup (see Sweep / Program.Main).
    /// Read verbatim, a planted line such as <c>Domain=Allow; calc.exe</c> executed
    /// as administrator: -EncodedCommand solves argv quoting, not script-level
    /// injection, so the payload ran as part of the script body.
    ///
    /// Escaping would be fragile here. There are exactly three firewall profiles and
    /// two actions, so an allow-list is both simpler and total: anything not on it is
    /// not data we wrote, and is dropped. Nothing that reaches the script can carry a
    /// separator, a quote or a newline.
    /// </remarks>
    private static Dictionary<string, string> ReadState()
    {
        // The only profile names Set-NetFirewallProfile -Name accepts.
        string[] validProfiles = { "Domain", "Private", "Public" };
        var d = new Dictionary<string, string>();
        try
        {
            foreach (var line in File.ReadAllLines(StatePath))
            {
                int i = line.IndexOf('=');
                if (i <= 0) continue;
                var name = line[..i].Trim();
                var act = line[(i + 1)..].Trim();

                var profile = Array.Find(validProfiles,
                    p => p.Equals(name, StringComparison.OrdinalIgnoreCase));
                if (profile is null) continue;   // not a profile we ever wrote

                // Same rule as the writer: preserve NotConfigured verbatim; only an
                // unknown value falls back to Allow. (C-05)
                var action = act.Equals("Block", StringComparison.OrdinalIgnoreCase) ? "Block"
                    : act.Equals("NotConfigured", StringComparison.OrdinalIgnoreCase) ? "NotConfigured"
                    : "Allow";
                d[profile] = action;
            }
        }
        catch (Exception error)
        {
            throw new InvalidOperationException(
                "kill-switch: cannot read the firewall recovery state", error);
        }
        foreach (string profile in validProfiles)
            if (!d.ContainsKey(profile))
                throw new InvalidOperationException(
                    $"kill-switch: recovery state is missing the {profile} firewall profile; refusing an unsafe guess");
        return d;
    }

    /// <summary>Run a PowerShell command via -EncodedCommand (no quoting pitfalls).
    /// When <paramref name="critical"/>, a terminating error / non-zero exit throws,
    /// so Engage fails closed if a rule can't be applied.</summary>
    private static string Ps(string command, bool critical)
    {
        // $ErrorActionPreference=Stop makes cmdlet errors terminate the process with
        // a non-zero exit code, which we can detect for the critical steps.
        //
        // powershell.exe serializes its ERROR stream as CLIXML whenever stderr is redirected
        // (which it always is here), so a failure used to surface as an unreadable `#< CLIXML`
        // blob — the one place where the message actually matters. For the critical steps,
        // catch in-script and echo the message on STDOUT as plain text instead. Non-critical
        // calls are left alone: their stdout is PARSED (GetOutboundActions), and an extra line
        // there would be misread as data.
        var full = critical
            ? "$ErrorActionPreference='Stop'; try {\n" + command +
              "\n} catch { [Console]::Out.WriteLine('QELI_ERR: ' + $_.Exception.Message); exit 1 }"
            : "$ErrorActionPreference='Stop'; " + command;
        var enc = Convert.ToBase64String(Encoding.Unicode.GetBytes(full));
        // Absolute path, not a bare name: CreateProcessW searches the calling image's
        // directory before System32, and this runs elevated. (Audit 2026-08-04, H-05.)
        var psi = new ProcessStartInfo(SystemPaths.PowerShell,
            $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {enc}")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = SystemPaths.SystemDirectory,
        };
        using var p = Process.Start(psi)!;
        // Drain both pipes ASYNCHRONOUSLY before waiting: a sequential ReadToEnd(stdout)
        // then ReadToEnd(stderr) deadlocks if PowerShell fills the stderr buffer while we
        // are still blocked on stdout EOF. And bound the wait — an unbounded WaitForExit
        // on a wedged powershell.exe would hang Engage (tunnel never comes up) or, worse,
        // Disengage (the kill-switch rules stay installed and the machine stays locked).
        var outTask = p.StandardOutput.ReadToEndAsync();
        var errTask = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(PsTimeoutMs))
        {
            try { p.Kill(entireProcessTree: true); } catch { /* already gone */ }
            var timedOut = $"kill-switch: PowerShell step timed out after {PsTimeoutMs} ms";
            if (critical) throw new InvalidOperationException(timedOut);
            return timedOut;
        }
        string o = Drain(outTask), e = Drain(errTask);
        if (critical && p.ExitCode != 0)
            throw new InvalidOperationException(
                $"kill-switch: PowerShell step failed (exit {p.ExitCode}): {ErrorDetail(o, e)}");
        return o + e;
    }

    /// <summary>The readable reason a critical step failed: the message our in-script catch
    /// echoed on stdout, falling back to stderr. A raw CLIXML blob is named rather than
    /// dumped — pasting it into a log tells the reader nothing.</summary>
    private static string ErrorDetail(string stdout, string stderr)
    {
        const string marker = "QELI_ERR: ";
        foreach (var line in stdout.Split('\n'))
        {
            var t = line.Trim();
            if (t.StartsWith(marker, StringComparison.Ordinal)) return t[marker.Length..];
        }
        var s = stderr.Trim();
        return s.StartsWith("#< CLIXML", StringComparison.Ordinal)
            ? "(PowerShell returned a serialized CLIXML error and no message reached stdout)"
            : s;
    }

    /// <summary>Upper bound for one PowerShell step. Generous — a firewall cmdlet can be
    /// slow on a loaded machine — but never unbounded.</summary>
    private const int PsTimeoutMs = 60_000;

    /// <summary>Collect an already-exited child's pipe text without blocking indefinitely.</summary>
    private static string Drain(Task<string> t)
    {
        try { return t.Wait(5_000) ? t.Result : ""; }
        catch { return ""; }
    }

    private static List<string> ResolveIps(string serverAddress)
    {
        try
        {
            return System.Net.Dns.GetHostAddresses(serverAddress)
                .Select(ip => ip.ToString()).Distinct().ToList();
        }
        catch { return new List<string>(); }
    }

    /// <summary>The system's configured DNS resolver IPs across all up interfaces. Used to
    /// SCOPE the kill-switch's port-53 allowance instead of opening 53 to any remote address.
    /// Loopback and link-local are excluded (not real upstream resolvers / can't be a valid
    /// -RemoteAddress); IPv6 scope ids are stripped. Empty on failure -> caller emits no DNS
    /// rule (fail closed).</summary>
    /// <summary>Is this address a resolver worth opening a hole for?
    ///
    /// Windows reports `fec0:0:0:ffff::1/2/3` as DNS servers on virtually every IPv6-enabled
    /// interface — they are hardcoded defaults in a prefix (`fec0::/10`) that RFC 3879
    /// deprecated in 2004, and nothing routes there. They used to sail through: the filter
    /// skipped IPv6 LINK-local but not SITE-local. Two costs. Six pointless firewall rules
    /// per connect, and — the one that matters — they make the resolver list look non-empty,
    /// so on a machine whose only listed servers are these phantoms the code believes it has
    /// allowed DNS while every real query is blocked. The fail-closed branch that would have
    /// said "physical DNS blocked, reconnects use the cached server IP" is skipped, and a
    /// hostname reconnect just fails with nothing in the log to explain it.
    ///
    /// Loopback is skipped for the same reason it is on the other platforms: a local stub is
    /// reachable regardless, and counting it as "we have a resolver" hides that the real
    /// upstreams are unknown. IPv4 link-local (169.254/16, APIPA) is the same class of
    /// phantom as fec0::.</summary>
    private static bool UsableResolver(System.Net.IPAddress address) =>
        Qeli.Shared.Vpn.PhysicalDnsPolicy.IsUsableResolver(address);

    private static List<string> ResolveDnsServers()
    {
        var list = new List<string>();
        try
        {
            foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                foreach (var dns in ni.GetIPProperties().DnsAddresses)
                {
                    if (!UsableResolver(dns)) continue;
                    // Strip any IPv6 scope id (%N) — New-NetFirewallRule -RemoteAddress rejects it.
                    var s = dns.ToString();
                    int pct = s.IndexOf('%');
                    if (pct >= 0) s = s[..pct];
                    list.Add(s);
                }
            }
        }
        catch { /* no resolvers -> no physical DNS allowance (fail closed) */ }
        return list.Distinct().ToList();
    }
}
