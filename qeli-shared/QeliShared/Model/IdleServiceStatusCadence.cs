namespace Qeli.Shared.Model;

/// <summary>Coalesce identical clean-idle snapshots without changing the observation protocol.</summary>
public sealed class IdleServiceStatusCadence(TimeSpan interval, TimeProvider? clock = null)
{
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private long? _publishedAt;
    private string? _detail;

    public void LeaveIdle() => _publishedAt = null;

    // Both the first snapshot and changed details are durable. A periodic heartbeat
    // only needs atomic visibility, not durability across a machine crash.
    public void Publish(string? detail, Func<bool, bool> write)
    {
        bool changed = !_publishedAt.HasValue || !string.Equals(_detail, detail, StringComparison.Ordinal);
        if (!changed && _clock.GetElapsedTime(_publishedAt!.Value) < interval) return;
        if (!write(changed)) return; // A transient write failure must not postpone retry.
        _detail = detail;
        _publishedAt = _clock.GetTimestamp();
    }
}
