using System.Text;
using System.Text.Json;
using Qeli.Shared;
using Qeli.Shared.Model;

namespace Qeli.Conformance;

internal static class UpdateMetadataConformance
{
    internal static void Run(Action<string, bool> check)
    {
        CheckPrivatePath(check);
        using var ordinary = new MemoryStream(Encoding.UTF8.GetBytes("[{\"tag_name\":\"v0.8.2\"}]"));
        using var doc = UpdateChecker.ReadMetadataAsync(ordinary, CancellationToken.None).GetAwaiter().GetResult();
        check("update metadata: ordinary JSON body loads", doc.RootElement[0].GetProperty("tag_name").GetString() == "v0.8.2");

        var exact = new byte[UpdateChecker.MaximumMetadataBytes];
        Array.Fill(exact, (byte)' ');
        exact[0] = (byte)'['; exact[1] = (byte)']';
        using var exactBody = new MemoryStream(exact);
        using var exactDoc = UpdateChecker.ReadMetadataAsync(exactBody, CancellationToken.None).GetAwaiter().GetResult();
        check("update metadata: exactly 1 MiB is accepted", exactDoc.RootElement.GetArrayLength() == 0);

        using var infinite = new EndlessStream();
        bool bounded = false;
        try { using var ignored = UpdateChecker.ReadMetadataAsync(infinite, CancellationToken.None).GetAwaiter().GetResult(); }
        catch (InvalidDataException) { bounded = true; }
        check("update metadata: an endless body stops at budget plus one byte",
            bounded && infinite.BytesRead == UpdateChecker.MaximumMetadataBytes + 1);

        using var stalled = new StalledStream();
        using var cancel = new CancellationTokenSource();
        var read = UpdateChecker.ReadMetadataAsync(stalled, cancel.Token);
        cancel.Cancel();
        bool cancelled = false;
        try { using var ignored = read.WaitAsync(TimeSpan.FromSeconds(2)).GetAwaiter().GetResult(); }
        catch (OperationCanceledException) { cancelled = true; }
        check("update metadata: body cancellation wakes a stalled read after headers", cancelled);

        using var malformed = new MemoryStream([0xff]);
        bool invalidRejected = false;
        try { using var ignored = UpdateChecker.ReadMetadataAsync(malformed, CancellationToken.None).GetAwaiter().GetResult(); }
        catch (JsonException) { invalidRejected = true; }
        check("update metadata: malformed UTF-8/JSON is rejected", invalidRejected);
    }

    private static void CheckPrivatePath(Action<string, bool> check)
    {
        var full = new VpnConfig { AddDefaultGateway = true };
        var split = VpnConfig.FromIni("[qeli]\nserver=vpn.example:443\nuser=test\npass=test\n"
            + "gateway=false\nrouting=split-tunnel\n");
        var excluded = new VpnConfig { AddDefaultGateway = true, ExcludeRoutes = ["192.0.2.0/24"] };
        var perApp = new VpnConfig { AddDefaultGateway = true, AppsMode = "exclude", Apps = ["fixture"] };
        bool Allowed(VpnConfig cfg) => UpdateCheckSession.AllowsNetwork(cfg, true, true, false, false);
        check("update route: protected full tunnel with tunnel DNS is admitted", Allowed(full));
        check("update route: split tunnel cannot start a request", !Allowed(split));
        check("update route: route exclusions disallow a request", !Allowed(excluded));
        check("update route: per-app mode disallows a request", !Allowed(perApp));
        check("update route: effective IPv4 or IPv6 bypass disallows a request",
            !UpdateCheckSession.AllowsNetwork(full, true, true, true, false)
            && !UpdateCheckSession.AllowsNetwork(full, true, true, false, true));
        check("update route: missing firewall or tunnel DNS disallows a request",
            !UpdateCheckSession.AllowsNetwork(full, false, true, false, false)
            && !UpdateCheckSession.AllowsNetwork(full, true, false, false, false));

        using var started = new ManualResetEventSlim();
        using var finished = new ManualResetEventSlim();
        var session = new UpdateCheckSession(async (_, ct) =>
        {
            started.Set();
            try { await Task.Delay(TimeSpan.FromSeconds(4), ct).ConfigureAwait(false); }
            finally { finished.Set(); }
            return null;
        });
        if (Allowed(split)) session.Open(CancellationToken.None);
        check("update route: split tunnel schedules no HTTP requests",
            session.TryCheck("0.8.5") is null && !started.IsSet);
        session.Open(CancellationToken.None);
        var request = session.TryCheck("0.8.5");
        check("update route: simultaneous manual and automatic checks share one request",
            request is not null && started.Wait(TimeSpan.FromSeconds(2))
            && ReferenceEquals(request, session.TryCheck("0.8.5")));
        session.Close();
        check("update route: teardown joins cancelled HTTP before closing access",
            finished.IsSet && request?.IsCompletedSuccessfully == true
            && session.TryCheck("0.8.5") is null);
    }

    private class EndlessStream : Stream
    {
        internal long BytesRead { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => BytesRead; set => throw new NotSupportedException(); }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            buffer.Span.Fill((byte)' ');
            BytesRead += buffer.Length;
            return ValueTask.FromResult(buffer.Length);
        }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class StalledStream : EndlessStream
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            return 0;
        }
    }
}
