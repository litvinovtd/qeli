using System.Buffers.Binary;
using System.IO.Pipes;
using Qeli.Shared.Vpn;

namespace QeliWin;

internal static class TrayGroupSelfTest
{
    internal static void Run(Action<string, bool> check)
    {
        var a = new TrayMember(Guid.NewGuid(), Environment.ProcessId, 1, "Office", VpnStatus.Connected,
            Service: false, CanConnect: false, CanDisconnect: true);
        var b = a with { Id = Guid.NewGuid(), Label = "Home" };
        var roster = new TrayRoster();
        roster.Observe(a, 100);
        roster.Observe(b, 100);
        check("tray: identical process can have safely distinct instance ids in the registry",
            roster.Snapshot(100).Length == 2);
        check("tray: command delivered only to the addressed instance and at most once",
            roster.Queue(b, TrayActionKind.Disconnect, 120)
            && roster.Observe(a, 200) is { Online: true, Action: null }
            && roster.Observe(b, 210).Action?.Kind == TrayActionKind.Disconnect
            && roster.Observe(b, 220) is { Online: true, Action: null });
        check("tray: a newer connection revision rejects stale clicks",
            roster.Queue(b, TrayActionKind.Disconnect, 230)
            && roster.Observe(b with { Revision = 2 }, 240) is { Online: true, Action: null }
            && !roster.Queue(b, TrayActionKind.Disconnect, 250));
        check("tray: expired commands are dropped even while the instance is still live",
            roster.Queue(a, TrayActionKind.Disconnect, 260)
            && roster.Observe(a, 3_260) is { Online: true, Action: null });
        check("tray: vanished instances disappear and cannot be commanded",
            roster.Snapshot(3_260 + TrayRoster.LeaseMs).Length == 0
            && !roster.Queue(a, TrayActionKind.Exit, 3_260 + TrayRoster.LeaseMs));
        check("tray: actions never reverse the reported direction",
            !new TrayAction(TrayActionKind.Connect, 1, 200).AppliesTo(a, 150)
            && !new TrayAction(TrayActionKind.Disconnect, 1, 200).AppliesTo(a, 200));

        var full = new TrayRoster();
        var accepted = Enumerable.Range(0, 64)
            .Select(_ => full.Observe(a with { Id = Guid.NewGuid() }, 100))
            .Count(reply => reply.Online);
        check("tray: a follower can tell a full roster from successful enrollment",
            accepted == 64 && !full.Observe(a, 100).Online &&
            full.Observe(a, 100 + TrayRoster.LeaseMs).Online);

        if (OperatingSystem.IsWindows())
        {
            ExerciseOwnerAndPipe(check, a);
            ExerciseAbandonedOwner(check);
        }
    }

    private static void ExerciseOwnerAndPipe(Action<string, bool> check, TrayMember member)
    {
        // WaitHandle mutex ownership is per thread. Keep the two simulated instances on
        // different threads; only the real kernel pipe and lease are under test, no VPN.
        string name = $"Qeli.Tray.Test.{Guid.NewGuid():N}";
        using var ready = new ManualResetEventSlim();
        using var leave = new ManualResetEventSlim();
        TrayGroup? owner = null;
        Exception? ownerError = null;
        var leader = new Thread(() =>
        {
            try
            {
                using var group = new TrayGroup(name);
                if (!group.TryBecomeOwner()) throw new InvalidOperationException("Failed to elect test owner");
                owner = group;
                ready.Set();
                leave.Wait(TimeSpan.FromSeconds(15));
            }
            catch (Exception error) { ownerError = error; ready.Set(); }
        }) { IsBackground = true };
        leader.Start();
        try
        {
            if (!ready.Wait(TimeSpan.FromSeconds(5)) || owner == null)
                throw new InvalidOperationException("Tray test owner did not start", ownerError);
            using var follower = new TrayGroup(name);
            check("tray: a second active instance cannot own a second icon", !follower.TryBecomeOwner());

            var impostor = member with { Pid = Environment.ProcessId + 1 };
            var rejected = follower.PollAsync(impostor).GetAwaiter().GetResult();
            check("tray: pipe rejects status claiming another process ID",
                !rejected.Online && owner.Peers().Length == 0);

            // Invalid length must be isolated to this request, not kill the listener.
            using (var badClient = new NamedPipeClientStream(".", name, PipeDirection.InOut,
                PipeOptions.CurrentUserOnly))
            {
                badClient.Connect(1_500);
                byte[] malformed = new byte[4];
                BinaryPrimitives.WriteInt32LittleEndian(malformed, int.MaxValue);
                badClient.Write(malformed);
            }

            var enrolled = follower.PollAsync(member).GetAwaiter().GetResult();
            check("tray: bounded real pipe accepts notice after malformed frame",
                enrolled.Online && owner.Peers().SingleOrDefault() == member);
            bool queued = owner.Send(member, TrayActionKind.Disconnect);
            var delivered = follower.PollAsync(member).GetAwaiter().GetResult();
            var next = follower.PollAsync(member).GetAwaiter().GetResult();
            check("tray: real pipe transfers an explicit command to its registered recipient",
                queued && delivered is { Online: true, Action.Kind: TrayActionKind.Disconnect }
                && next is { Online: true, Action: null });

            leave.Set();
            check("tray: exit releases the lease and the surviving instance can listen",
                leader.Join(TimeSpan.FromSeconds(5)) && follower.TryBecomeOwner());
            if (ownerError != null) throw new InvalidOperationException("Tray test owner failed", ownerError);
        }
        finally
        {
            leave.Set();
            leader.Join(TimeSpan.FromSeconds(5));
        }
    }

    private static void ExerciseAbandonedOwner(Action<string, bool> check)
    {
        string name = $"Qeli.Tray.Test.{Guid.NewGuid():N}";
        using var abandoned = new Mutex(false, @"Local\Qeli.Tray." + name);
        var leader = new Thread(() => abandoned.WaitOne()) { IsBackground = true };
        leader.Start();
        using var survivor = new TrayGroup(name);
        check("tray: an abandoned Windows lease is recoverable",
            leader.Join(TimeSpan.FromSeconds(5)) && survivor.TryBecomeOwner());
    }
}
