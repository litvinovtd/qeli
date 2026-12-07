using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using Qeli.Shared.Vpn;

namespace QeliWin;

internal enum TrayActionKind { Show = 1, Connect, Disconnect, Exit }

internal sealed record TrayMember(Guid Id, int Pid, long Revision, string Label,
    VpnStatus Status, bool Service, bool CanConnect, bool CanDisconnect)
{
    internal bool IsValid => Id != Guid.Empty && Pid > 0 && Revision > 0 &&
        Label is { Length: <= 96 } && Enum.IsDefined(Status) && !(CanConnect && CanDisconnect);

    internal bool Allows(TrayActionKind kind) => kind switch
    {
        TrayActionKind.Show or TrayActionKind.Exit => true,
        TrayActionKind.Connect => CanConnect,
        TrayActionKind.Disconnect => CanDisconnect,
        _ => false,
    };
}

internal sealed record TrayAction(TrayActionKind Kind, long Revision, long Until)
{
    internal bool AppliesTo(TrayMember member, long now) => now < Until && member.Allows(Kind) &&
        (Kind is TrayActionKind.Show or TrayActionKind.Exit || Revision == member.Revision);
}

internal readonly record struct TrayPoll(bool Online, TrayAction? Action);

/// <summary>Ephemeral UI state only. The session that owns a connection still executes its actions.</summary>
internal sealed class TrayRoster
{
    internal const int LeaseMs = 5_000;
    private const int MaxPeers = 64;
    private sealed record Entry(TrayMember Member, long Seen, TrayAction? Pending);
    private readonly Dictionary<Guid, Entry> _entries = new();

    internal TrayPoll Observe(TrayMember member, long now)
    {
        lock (_entries)
        {
            Prune(now);
            if (!member.IsValid) return default;
            _entries.TryGetValue(member.Id, out var previous);
            if (previous != null && previous.Member.Pid != member.Pid) return default;
            if (previous == null && _entries.Count >= MaxPeers) return default;
            _entries[member.Id] = new Entry(member, now, null);
            var pending = previous?.Pending;
            return new TrayPoll(true, pending?.AppliesTo(member, now) == true ? pending : null);
        }
    }

    internal bool Queue(TrayMember member, TrayActionKind kind, long now)
    {
        lock (_entries)
        {
            Prune(now);
            if (!_entries.TryGetValue(member.Id, out var entry) ||
                entry.Member.Pid != member.Pid || entry.Pending != null) return false;
            var action = new TrayAction(kind, member.Revision, now + 2_500);
            if (!action.AppliesTo(entry.Member, now)) return false;
            _entries[member.Id] = entry with { Pending = action };
            return true;
        }
    }

    internal TrayMember[] Snapshot(long now)
    {
        lock (_entries)
        {
            Prune(now);
            return _entries.Values.Select(entry => entry.Member).OrderBy(member => member.Pid).ToArray();
        }
    }

    private void Prune(long now)
    {
        foreach (var id in _entries.Where(pair => now - pair.Value.Seen >= LeaseMs).Select(pair => pair.Key).ToArray())
            _entries.Remove(id);
    }
}

/// <summary>
/// The UI thread takes/releases a Windows-session-local lease. Only its holder creates
/// the icon and listens on the pipe. A dead process leaves an abandoned mutex, not a stale file.
/// </summary>
internal sealed class TrayGroup : IDisposable
{
    private const int MaxFrame = 2_048;
    private readonly string _pipeName;
    private readonly uint _session;
    private readonly Mutex _lease;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly CancellationToken _stop;
    private NamedPipeServerStream? _server;
    private TrayRoster? _roster;
    private bool _disposed;

    internal TrayGroup() : this(SessionName()) { }

    internal TrayGroup(string name)
    {
        _pipeName = name;
        using var process = Process.GetCurrentProcess();
        _session = (uint)process.SessionId;
        _lease = new Mutex(false, @"Local\Qeli.Tray." + name);
        _stop = _lifetime.Token;
    }

    private static string SessionName()
    {
        using var identity = WindowsIdentity.GetCurrent();
        using var process = Process.GetCurrentProcess();
        return $"Qeli.Tray.v2.{identity.User!.Value}.{process.SessionId}";
    }

    internal bool TryBecomeOwner()
    {
        if (_disposed) return false;
        if (_server != null) return true;
        try { if (!_lease.WaitOne(0)) return false; }
        catch (AbandonedMutexException) { /* the previous owning process has exited */ }
        try
        {
            var roster = new TrayRoster();
            var server = new NamedPipeServerStream(_pipeName, PipeDirection.InOut, 1,
                PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            _roster = roster;
            _server = server;
            _ = Task.Run(() => ServeAsync(server, roster, _session, _stop));
            return true;
        }
        catch
        {
            _lease.ReleaseMutex();
            throw;
        }
    }

    internal TrayMember[] Peers() => _roster?.Snapshot(Environment.TickCount64) ?? [];
    internal bool Send(TrayMember member, TrayActionKind kind) =>
        _roster?.Queue(member, kind, Environment.TickCount64) == true;

    internal async Task<TrayPoll> PollAsync(TrayMember member)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_stop);
        deadline.CancelAfter(900);
        try
        {
            using var client = new NamedPipeClientStream(".", _pipeName, PipeDirection.InOut,
                PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            await client.ConnectAsync(300, deadline.Token).ConfigureAwait(false);
            if (!GetNamedPipeServerSessionId(client.SafePipeHandle, out uint session) || session != _session)
                return default;
            await WriteFrameAsync(client, member, deadline.Token).ConfigureAwait(false);
            var reply = await ReadFrameAsync<TrayPoll>(client, deadline.Token).ConfigureAwait(false);
            // DisconnectNamedPipe discards unread bytes. Acknowledge the reply before
            // the owner reuses the pipe, without blocking a caller on WaitForPipeDrain.
            await client.WriteAsync(new byte[] { 1 }, deadline.Token).ConfigureAwait(false);
            return reply;
        }
        catch (Exception error) when (IsIpcFailure(error))
        {
            // Offline/closing owner is expected; the next UI tick can claim the lease.
            return default;
        }
    }

    private static async Task ServeAsync(NamedPipeServerStream server, TrayRoster roster,
        uint session, CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            try
            {
                await server.WaitForConnectionAsync(stop).ConfigureAwait(false);
                if (!GetNamedPipeClientSessionId(server.SafePipeHandle, out uint clientSession) ||
                    clientSession != session || !GetNamedPipeClientProcessId(server.SafePipeHandle, out uint pid))
                    continue;
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
                deadline.CancelAfter(750);
                var member = await ReadFrameAsync<TrayMember>(server, deadline.Token).ConfigureAwait(false);
                var reply = member != null && member.Pid == pid
                    ? roster.Observe(member, Environment.TickCount64) : default;
                await WriteFrameAsync(server, reply, deadline.Token).ConfigureAwait(false);
                await server.ReadExactlyAsync(new byte[1], deadline.Token).ConfigureAwait(false);
            }
            catch (Exception error) when (IsIpcFailure(error)) { /* drop this request only */ }
            finally
            {
                try { server.Disconnect(); }
                catch (Exception error) when (error is IOException or InvalidOperationException) { }
            }
            if (!stop.IsCancellationRequested)
                await Task.Yield(); // don't spin inline even if a platform adapter fails synchronously
        }
    }

    private static bool IsIpcFailure(Exception error) => error is IOException or UnauthorizedAccessException
        or TimeoutException or OperationCanceledException or JsonException or InvalidDataException
        or ObjectDisposedException;

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientSessionId(SafePipeHandle pipe, out uint session);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerSessionId(SafePipeHandle pipe, out uint session);

    private static async ValueTask<T?> ReadFrameAsync<T>(Stream stream, CancellationToken cancel)
    {
        byte[] header = new byte[4];
        await stream.ReadExactlyAsync(header, cancel).ConfigureAwait(false);
        int size = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (size is < 1 or > MaxFrame) throw new InvalidDataException("Invalid tray message size");
        byte[] data = new byte[size];
        await stream.ReadExactlyAsync(data, cancel).ConfigureAwait(false);
        return JsonSerializer.Deserialize<T>(data);
    }

    private static async ValueTask WriteFrameAsync<T>(Stream stream, T value, CancellationToken cancel)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(value);
        if (payload.Length > MaxFrame) throw new InvalidDataException("Tray message exceeds size limit");
        byte[] frame = new byte[4 + payload.Length];
        BinaryPrimitives.WriteInt32LittleEndian(frame, payload.Length);
        payload.CopyTo(frame, 4);
        await stream.WriteAsync(frame, cancel).ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _lifetime.Cancel();
        if (_server != null)
        {
            // Dispose the old pipe before election can succeed in another process.
            _server.Dispose();
            _lease.ReleaseMutex();
        }
        _lease.Dispose();
        _lifetime.Dispose();
    }
}
