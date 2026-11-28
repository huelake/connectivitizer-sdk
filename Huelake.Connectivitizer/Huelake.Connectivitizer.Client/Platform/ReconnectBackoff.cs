namespace Huelake.Connectivitizer.Client.Platform;

/// <summary>
/// How long an endpoint waits before it tries the control plane again (protocol section 8.1). The back-off starts
/// at 1 s and doubles up to 5 minutes with every attempt that does not reach <c>welcome</c> and with every loss of a
/// connection; only <c>welcome</c> resets it. Every wait is random, so that a fleet refused or dropped together does not come back together.
/// </summary>
internal sealed class ReconnectBackoff(Func<double>? random = null)
{
    public static readonly TimeSpan Initial = TimeSpan.FromSeconds(1);
    public static readonly TimeSpan Maximum = TimeSpan.FromMinutes(5);

    private readonly Func<double> _random = random ?? Random.Shared.NextDouble;

    /// <summary>The back-off the next failed attempt waits from (between half of it and all of it).</summary>
    public TimeSpan Current { get; private set; } = Initial;

    /// <summary>
    /// An attempt did not reach <c>welcome</c>: a login or WebSocket request failed or was refused, hello was answered
    /// with an error or not in time, or the connection was lost before. A delay the control plane named comes first:
    /// that many seconds plus a random 0 to 25 % of it, when that is longer than the back-off.
    /// </summary>
    public TimeSpan Failed(TimeSpan? retryAfter = null)
    {
        TimeSpan wait = Between(Current / 2, Current);
        if (retryAfter is { } asked && asked > TimeSpan.Zero && Between(asked, asked * 1.25) is var named && named > wait)
        {
            wait = named;
        }
        Double();
        return wait;
    }

    /// <summary>The connection reached <c>welcome</c>.</summary>
    public void Welcomed() => Current = Initial;

    /// <summary>
    /// A connection that had reached <c>welcome</c> was lost: the first attempt waits a random 1 to 5 s, so that a fleet
    /// the control plane dropped all at once (a restart, a deploy) spreads its logins out. The back-off continues from there.
    /// </summary>
    public TimeSpan Lost()
    {
        TimeSpan wait = Between(TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(5));
        Double();
        return wait;
    }

    /// <summary>
    /// Closed with 4401 <c>CONFLICT</c>, because another connection of the same device took over: a random 15 to 30 s,
    /// so that two agents started with the same device key do not knock each other off every second.
    /// </summary>
    public TimeSpan Conflict()
    {
        TimeSpan wait = Between(TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(30));
        Double();
        return wait;
    }

    /// <summary>A device waits a random 0 to 1 s before its first login, so that devices powered on together do not log in in the same instant.</summary>
    public TimeSpan FirstLogin() => Between(TimeSpan.Zero, TimeSpan.FromSeconds(1));

    private void Double() => Current = Current * 2 < Maximum ? Current * 2 : Maximum;

    private TimeSpan Between(TimeSpan least, TimeSpan most) => least + (most - least) * Math.Clamp(_random(), 0, 1);
}
