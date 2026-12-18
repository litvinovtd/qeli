using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using Qeli.Shared.Vpn;

namespace QeliWin.Service;

/// <summary>
/// Installs/controls the Qeli Windows Service. Create/delete go through the Win32 SCM
/// API (robust binPath quoting); start/stop/status use ServiceController. The service
/// runs as LocalSystem with auto-start; saved connection intent controls the tunnel.
/// </summary>
public static class ServiceManager
{
    public const string ServiceName = "QeliWinSvc";
    private const string DisplayName = "Qeli VPN Service";

    private static string? registeredHost;
    private static string ExePath => registeredHost ??
        Environment.ProcessPath ?? Process.GetCurrentProcess().MainModule!.FileName;

    /// <summary>
    /// Refuse to register a LocalSystem service pointing at an executable a
    /// non-administrator can overwrite.
    /// </summary>
    /// <remarks>
    /// The service runs as LocalSystem and starts at boot from whatever path is
    /// recorded here. qeli ships as a portable exe and the README says to copy it
    /// "anywhere" — so the recorded path is routinely something like
    /// <c>%USERPROFILE%\Downloads</c>, which the user (and anything running as the
    /// user) can rewrite. Replacing that file after installation is then a durable
    /// SYSTEM foothold that survives reboots and needs no elevation at any point.
    ///
    /// Requiring a protected root is the cheap, robust half of the fix: those
    /// directories are writable only by administrators, so an attacker who can
    /// modify the binary there already has the privileges they would be stealing.
    /// </remarks>
    internal static void EnsureProtectedLocation(string exePath)
    {
        string full;
        try { full = Path.GetFullPath(exePath); }
        catch (Exception e) { throw new InvalidOperationException($"Cannot resolve '{exePath}': {e.Message}"); }

        string[] roots =
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
        };
        bool underProtectedRoot = false;
        foreach (var root in roots)
        {
            if (string.IsNullOrEmpty(root)) continue;
            var r = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar);
            if (full.StartsWith(r + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            {
                underProtectedRoot = true;
                break;
            }
        }

        if (!underProtectedRoot)
        {
            throw new InvalidOperationException(
                "Refusing to install the Windows service: it would run as LocalSystem at boot " +
                $"from \"{full}\", a location a standard user can overwrite. Anyone able to " +
                "write that file could then run code as SYSTEM on every boot." +
                Environment.NewLine + Environment.NewLine +
                @"Move QeliWin under Program Files (e.g. C:\Program Files\QeliWin\) and " +
                "install the service from there.");
        }

        // Being UNDER Program Files is not the same as being protected.
        //
        // The prefix test was the whole check, and it is not sufficient: `C:\Windows\Temp`
        // sits under a "protected" root and is writable by every user by design, and any
        // third-party installer can create a permissive directory under Program Files. Either
        // way a standard user replaces the binary that the SCM then launches as LocalSystem at
        // boot — the exact escalation the prefix test exists to prevent, reached through a
        // path that satisfies it. The macOS side already walks the real ownership/permissions
        // (ServiceManager.EnsureProtectedLocation there); Windows only compared strings.
        //
        // So inspect the actual DACL of the file and of every directory above it, and refuse
        // if any of them grants write to a non-privileged principal. (Audit 2026-08-04.)
        foreach (var path in PathAndAncestors(full))
        {
            var who = NonAdminWriterOn(path, ancestor: !path.Equals(full, StringComparison.OrdinalIgnoreCase));
            if (who != null)
            {
                throw new InvalidOperationException(
                    "Refusing to install the Windows service: it would run as LocalSystem at " +
                    $"boot from \"{full}\", but \"{path}\" grants write access to \"{who}\". " +
                    "Anyone in that group could replace the binary and run code as SYSTEM on " +
                    "every boot." + Environment.NewLine + Environment.NewLine +
                    @"Install under a directory only administrators can write (e.g. " +
                    @"C:\Program Files\QeliWin\), or fix its permissions.");
            }
        }
    }

    /// <summary>The path itself, then each parent up to and including the drive root.</summary>
    private static IEnumerable<string> PathAndAncestors(string full)
    {
        for (var p = full; !string.IsNullOrEmpty(p); p = Path.GetDirectoryName(p) ?? "")
        {
            yield return p;
            if (Path.GetPathRoot(p)?.Equals(p, StringComparison.OrdinalIgnoreCase) == true) yield break;
        }
    }

    /// <summary>Fail closed for unknown writers, owners, reparse points or unreadable ACLs.</summary>
    internal static string? NonAdminWriterOn(string path, bool ancestor = false, bool privateFile = false)
    {
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                return "reparse point";
            var sec = Directory.Exists(path)
                ? (FileSystemSecurity)new DirectoryInfo(path).GetAccessControl()
                : new FileInfo(path).GetAccessControl();
            return UntrustedAccess(sec, ancestor, privateFile);
        }
        catch (Exception error) { return $"unverifiable ACL ({error.GetType().Name})"; }
    }

    internal static string? UntrustedAccess(FileSystemSecurity sec, bool ancestor = false, bool privateFile = false)
    {
        static bool Trusted(SecurityIdentifier sid) =>
            sid.IsWellKnown(WellKnownSidType.LocalSystemSid)
            || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)
            || sid.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"; // TrustedInstaller

        if (sec.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !Trusted(owner))
            return "untrusted owner";
        if (new RawSecurityDescriptor(sec.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl == null)
            return "unrestricted DACL";

        var dangerous = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles
            | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        // Creating new siblings in an ancestor (e.g. C:\\) does not replace an existing
        // protected child. Delete-child and ownership/DACL changes DO allow replacement.
        if (!ancestor)
            dangerous |= FileSystemRights.WriteData | FileSystemRights.AppendData
                | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes;
        if (privateFile) dangerous |= FileSystemRights.ReadData;
        foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow
                || (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0
                || (rule.FileSystemRights & dangerous) == 0) continue;
            if (rule.IdentityReference is not SecurityIdentifier sid || !Trusted(sid))
                return rule.IdentityReference.Value;
        }
        return null;
    }

    // ── Win32 SCM ────────────────────────────────────────────────────────────────
    private const uint SC_MANAGER_ALL_ACCESS = 0xF003F;
    private const uint SERVICE_ALL_ACCESS = 0xF01FF;
    private const uint SERVICE_WIN32_OWN_PROCESS = 0x10;
    private const uint SERVICE_AUTO_START = 0x2;
    private const uint SERVICE_ERROR_NORMAL = 0x1;
    private const int ERROR_SERVICE_EXISTS = 1073;
    private const int ERROR_SERVICE_DOES_NOT_EXIST = 1060;
    private const int ERROR_SERVICE_MARKED_FOR_DELETE = 1072;

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint access);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateService(IntPtr scm, string serviceName, string displayName,
        uint desiredAccess, uint serviceType, uint startType, uint errorControl, string binaryPath,
        string? loadOrderGroup, IntPtr tagId, string? dependencies, string? serviceStartName, string? password);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenService(IntPtr scm, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DeleteService(IntPtr service);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr handle);

    // ── public API ────────────────────────────────────────────────────────────────
    public static bool IsInstalled()
    {
        // Dispose every enumerated controller, including those after an early match.
        var services = ServiceController.GetServices();
        try { return services.Any(s => s.ServiceName.Equals(ServiceName, StringComparison.OrdinalIgnoreCase)); }
        finally { foreach (var service in services) service.Dispose(); }
    }

    public static ServiceControllerStatus GetStatus()
    {
        using var sc = new ServiceController(ServiceName);
        sc.Refresh();
        return sc.Status; // Query failures must not masquerade as Disconnected.
    }

    internal static void EnsureRegistration()
    {
        var registration=ServiceRegistration.Read(ServiceName);
        if(!registration.Command.Equals($"\"{ExePath}\" --service",StringComparison.OrdinalIgnoreCase))
            UseRegisteredHost();
        else {
            ServiceRegistration.Validate(registration,ExePath,EnsureProtectedLocation);
            EnsureProtectedSidecars(ExePath);
        }
    }

    private static void EnsureProtectedSidecars(string executable)
    {
        string directory=Path.GetDirectoryName(executable)!;
        if(!File.Exists(Path.Combine(directory,"QeliWindowsRuntime.dll"))
            && !File.Exists(Path.ChangeExtension(executable,".runtimeconfig.json"))) return;
        ValidatePackageTree(directory,path=> {
            var unsafeAccess=NonAdminWriterOn(path);
            if(unsafeAccess!=null) throw new UnauthorizedAccessException("Untrusted service dependency: "+path);
        });
    }

    internal static void ValidatePackageTree(string directory,Action<string> requireTrusted)
    {
        var pending=new Stack<(string path,int depth)>();pending.Push((directory,0));int count=0;
        while(pending.TryPop(out var item)) {
            if(item.depth>8 || ++count>2048) throw new IOException("Service package exceeds validation bounds");
            if((File.GetAttributes(item.path)&FileAttributes.ReparsePoint)!=0) throw new IOException("Linked service dependencies are refused");
            requireTrusted(item.path);
            if(Directory.Exists(item.path)) foreach(var child in Directory.EnumerateFileSystemEntries(item.path)) {
                if(count+pending.Count>=2048) throw new IOException("Service package exceeds validation bounds");
                pending.Push((child,item.depth+1));
            }
        }
    }

    internal static void UseRegisteredHost()
    {
        var registration=ServiceRegistration.Read(ServiceName);
        const string suffix="\" --service";
        if(!registration.Command.StartsWith('"') || !registration.Command.EndsWith(suffix,StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Unexpected Qeli service registration");
        string executable=registration.Command[1..^suffix.Length];
        ServiceRegistration.Validate(registration,executable,EnsureProtectedLocation);
        EnsureProtectedSidecars(executable);
        var name=FileVersionInfo.GetVersionInfo(executable).OriginalFilename;
        if(name is not ("QeliWin.dll" or "qeli-cli.dll")) throw new InvalidOperationException("Service is not a Qeli host");
        registeredHost=executable;
    }
    internal static void InstallIdle() => InstallCore(false);
    public static void Install() => InstallCore(true);
    private static void InstallCore(bool connectRequested)
    {
        using var commandGate=WindowsControlGate.Acquire();
        if(!IsInstalled()) registeredHost=null;
        EnsureProtectedLocation(ExePath);
        EnsureProtectedSidecars(ExePath);
        var scm = OpenSCManager(null, null, SC_MANAGER_ALL_ACCESS);
        if (scm == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenSCManager failed");
        try
        {
            var svc = CreateService(scm, ServiceName, DisplayName, SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                $"\"{ExePath}\" --service", null, IntPtr.Zero, null, null /* LocalSystem */, null);
            if (svc == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                if (err != ERROR_SERVICE_EXISTS) throw new Win32Exception(err, "CreateService failed");
                EnsureRegistration();
            }
            else CloseServiceHandle(svc);
        }
        finally { CloseServiceHandle(scm); }
        ServiceState.SetDesiredConnected(connectRequested);
    }

    public static void Uninstall()
    {
        using var commandGate=WindowsControlGate.Acquire();
        ServiceState.SetDesiredConnected(false);
        Stop();
        var scm = OpenSCManager(null, null, SC_MANAGER_ALL_ACCESS);
        if (scm == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenSCManager failed");
        try
        {
            var svc = OpenService(scm, ServiceName, SERVICE_ALL_ACCESS);
            if (svc == IntPtr.Zero)
            {
                int error = Marshal.GetLastWin32Error();
                if (error != ERROR_SERVICE_DOES_NOT_EXIST)
                    throw new Win32Exception(error, "OpenService failed");
                return;
            }
            try
            {
                if (!DeleteService(svc))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error != ERROR_SERVICE_MARKED_FOR_DELETE)
                        throw new Win32Exception(error, "DeleteService failed");
                }
            }
            finally { CloseServiceHandle(svc); }
        }
        finally { CloseServiceHandle(scm); }
    }

    public static void Start() => StartWithTimeout(TimeSpan.FromSeconds(20));
    internal static void StartWithTimeout(TimeSpan budget, bool connectRequested=true)
    {
        using var commandGate=WindowsControlGate.Acquire();
        EnsureRegistration(); // Refuse legacy/mismatched registration before arming boot intent.
        if (ServiceState.PreviousCleanupFailure(ServiceState.ReadExistingStatus()) is { } cleanupFailure)
            throw new InvalidOperationException(cleanupFailure);
        if(connectRequested) ServiceState.SetDesiredConnected(true);
        var clock=Stopwatch.StartNew();
        TimeSpan Remaining() => budget-clock.Elapsed > TimeSpan.Zero ? budget-clock.Elapsed : throw new System.TimeoutException();
        try
        {
            using var sc = new ServiceController(ServiceName);
            sc.Refresh();
            if (sc.Status == ServiceControllerStatus.StopPending)
            {
                sc.WaitForStatus(ServiceControllerStatus.Stopped, Remaining());
                sc.Refresh();
            }
            if (sc.Status == ServiceControllerStatus.Stopped)
                sc.Start();
            sc.WaitForStatus(ServiceControllerStatus.Running, Remaining());
        }
        catch (Exception startFailure)
        {
            // Preserve both failures if disarming intent also fails.
            try { ServiceState.SetDesiredConnected(false); }
            catch (Exception rollback) { throw new AggregateException("Service start and intent rollback failed", startFailure, rollback); }
            throw;
        }
    }

    public static void Stop() => StopWithTimeout(TimeSpan.FromSeconds(20));
    internal static void StopWithTimeout(TimeSpan budget)
    {
        using var commandGate=WindowsControlGate.Acquire();
        // Write this before asking SCM to stop. A crash, timeout or reboot can then only
        // produce an idle auto-started daemon, never an unsolicited VPN connection.
        long requestedAt = ServiceMonotonicClock.NowMilliseconds;
        ServiceState.SetDesiredConnected(false);
        if (!IsInstalled()) return;
        using var sc = new ServiceController(ServiceName);
        sc.Refresh();
        var initial = sc.Status;
        StopController(sc.Refresh, () => sc.Status, () => sc.CanStop, sc.Stop, sc.WaitForStatus, budget);
        RequireCleanShutdown(ServiceState.ReadExistingStatus(), initial, requestedAt, ServiceMonotonicClock.NowMilliseconds);
    }

    internal static void RequireCleanShutdown(ServiceStatus? snapshot, ServiceControllerStatus initial,
        long requestedAt, long now)
    {
        // A newly installed service may never have run. Every active stop must be acknowledged.
        if (initial == ServiceControllerStatus.Stopped && snapshot is null) return;
        if (snapshot?.Status == nameof(VpnStatus.Error))
            throw new InvalidOperationException(snapshot.Extra ?? "Windows service did not complete network cleanup");
        if (snapshot?.Status == nameof(VpnStatus.Disconnected) && snapshot.CleanShutdown != false)
        {
            if (initial == ServiceControllerStatus.Stopped) return;
            if (snapshot.MonotonicTimeMs is long observed && observed <= now &&
                (observed >= requestedAt || (initial == ServiceControllerStatus.StopPending && snapshot.CleanShutdown == true)))
                return;
        }
        throw new InvalidOperationException("Windows service did not confirm a clean network shutdown");
    }

    internal static void StopController(Action refresh, Func<ServiceControllerStatus> status,
        Func<bool> canStop, Action stop, Action<ServiceControllerStatus, TimeSpan> wait, TimeSpan? budget=null)
    {
        var elapsed = Stopwatch.StartNew();
        void Wait(ServiceControllerStatus target)
        {
            var remaining = (budget ?? TimeSpan.FromSeconds(20)) - elapsed.Elapsed;
            if (remaining <= TimeSpan.Zero) throw new System.TimeoutException("Service stop exceeded 20 seconds");
            wait(target, remaining);
            refresh();
            if (status() != target)
                throw new InvalidOperationException($"Service changed state after waiting for {target}; cleanup is not confirmed");
        }
        refresh();
        if (status() == ServiceControllerStatus.StartPending)
            Wait(ServiceControllerStatus.Running);
        if (status() == ServiceControllerStatus.Stopped) return;
        if (status() == ServiceControllerStatus.StopPending)
        {
            Wait(ServiceControllerStatus.Stopped);
            return;
        }
        if (!canStop())
            throw new InvalidOperationException($"Service cannot stop in state {status()}; cleanup is not confirmed");
        stop();
        Wait(ServiceControllerStatus.Stopped);
    }
}
