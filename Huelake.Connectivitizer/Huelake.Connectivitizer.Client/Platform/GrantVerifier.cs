using System.Security.Cryptography;
using Huelake.Connectivitizer.Protocol;

namespace Huelake.Connectivitizer.Client.Platform;

/// <summary>
/// Verifies session grants on the endpoint, offline, with the control plane's published public
/// keys. An endpoint acts on a grant because its signature checks out, not because of the channel
/// it arrived on.
///
/// The keys are fetched when a grant names a key (<c>kid</c>) that is not known yet, at most once in 30 s
/// (protocol section 11.6) - for a session's start and for its lease renewals alike, so that a session
/// running while the control plane changes its signing key is renewed with the new key instead of
/// ending with LEASE_EXPIRED. A key is forgotten when the latest document no longer lists it, or a
/// <c>welcome</c> leaves it out of <c>grantKeys</c>; one a welcome left out stays forgotten until a later welcome
/// names it again, whatever a document still lists: a key removed after a leak verifies nothing here any more.
/// A key that first appears in a document fetched later is learned.
/// </summary>
internal sealed class GrantVerifier(PlatformApi api, TimeProvider? time = null)
{
    private static readonly TimeSpan MinRefreshInterval = TimeSpan.FromSeconds(30);

    private readonly TimeProvider _time = time ?? TimeProvider.System;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Lock _lock = new();
    private volatile Dictionary<string, ECDsa> _keys = new(StringComparer.Ordinal);

    /// <summary>Every key id met so far, in a document or a <c>welcome</c>.</summary>
    private readonly HashSet<string> _seen = new(StringComparer.Ordinal);

    /// <summary>Key ids a <c>welcome</c> left out and no later one named again: not taken from any document.</summary>
    private readonly HashSet<string> _withdrawn = new(StringComparer.Ordinal);
    private long? _lastRefresh;

    /// <summary>The key ids this verifier accepts grants from right now.</summary>
    internal IReadOnlyCollection<string> KnownKeyIds => _keys.Keys.ToArray();

    /// <summary>
    /// Takes the <c>grantKeys</c> of a <c>welcome</c>: every key met so far that it does not name is withdrawn (forgotten,
    /// and not learned again from a document until a welcome names it), and a key it names that is not known yet is
    /// fetched. A control plane that names none (an older one) changes nothing.
    /// </summary>
    public void Learn(string[]? grantKeys)
    {
        if (grantKeys is null)
        {
            return;
        }
        var named = new HashSet<string>(grantKeys, StringComparer.Ordinal);
        bool fetch;
        lock (_lock)
        {
            _seen.UnionWith(_keys.Keys);
            foreach (string kid in _seen)
            {
                if (!named.Contains(kid))
                {
                    _withdrawn.Add(kid);
                }
            }
            _withdrawn.ExceptWith(named);
            _seen.UnionWith(named);
            Dictionary<string, ECDsa> keys = _keys;
            if (keys.Keys.Any(_withdrawn.Contains))
            {
                _keys = keys.Where(k => !_withdrawn.Contains(k.Key)).ToDictionary(StringComparer.Ordinal);
            }
            fetch = named.Any(kid => !_keys.ContainsKey(kid));
        }
        if (fetch)
        {
            _ = RefreshAsync(CancellationToken.None);
        }
    }

    private bool IsWithdrawn(string keyId)
    {
        lock (_lock)
        {
            return _withdrawn.Contains(keyId);
        }
    }

    /// <param name="forSessionStart">True for the grant a session starts with, false for a lease renewal.</param>
    public async Task<GrantValidation> ValidateAsync(string token, string audience, bool forSessionStart, CancellationToken cancellationToken)
    {
        if (!CompactJws.TryReadKeyId(token, out string keyId))
        {
            return new GrantValidation(null, ErrorCodes.GrantInvalid);
        }
        if (!_keys.ContainsKey(keyId) && !IsWithdrawn(keyId))
        {
            await RefreshAsync(cancellationToken).ConfigureAwait(false);
        }
        return Validate(token, audience, forSessionStart);
    }

    private GrantValidation Validate(string token, string audience, bool forSessionStart)
    {
        Dictionary<string, ECDsa> keys = _keys;
        return SessionGrantToken.Validate(token, kid => keys.GetValueOrDefault(kid), audience, DateTimeOffset.UtcNow, forSessionStart);
    }

    private async Task RefreshAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_lastRefresh is { } last && _time.GetElapsedTime(last) < MinRefreshInterval)
            {
                return;
            }
            _lastRefresh = _time.GetTimestamp();
            // The document replaces what was cached: a key it no longer lists is forgotten, a withdrawn one is not taken.
            Dictionary<string, ECDsa> fetched = await api.GetGrantKeysAsync(cancellationToken).ConfigureAwait(false);
            lock (_lock)
            {
                _seen.UnionWith(fetched.Keys);
                _keys = fetched.Where(k => !_withdrawn.Contains(k.Key)).ToDictionary(StringComparer.Ordinal);
            }
        }
        catch (Exception ex) when (ex is PlatformException or System.Text.Json.JsonException or FormatException or CryptographicException or OperationCanceledException)
        {
            // Without keys the grant simply does not validate; the caller reports GRANT_INVALID.
        }
        finally
        {
            _gate.Release();
        }
    }
}

/// <summary>What this implementation supports, announced to the control plane and to peers.</summary>
internal static class LocalCapabilities
{
    /// <summary>
    /// What an endpoint announces: the end-to-end layers it is configured for (a certificate, shared
    /// keys, or both) and the direct transports its options leave switched on.
    /// </summary>
    public static string[] For(bool disableDirect, DirectTransports transports, bool certificate = true, bool sharedKey = false)
    {
        List<string> capabilities = [Capabilities.MuxYamux, Capabilities.PathRelayWs];
        if (certificate)
        {
            capabilities.Insert(0, Capabilities.E2eTls13);
        }
        if (sharedKey)
        {
            capabilities.Add(Capabilities.E2eSharedKey);
        }
        if (!disableDirect && transports.HasFlag(DirectTransports.Tcp))
        {
            capabilities.Add(Capabilities.PathTcp);
        }
        if (!disableDirect && transports.HasFlag(DirectTransports.Udp))
        {
            capabilities.Add(Capabilities.PathUdpKcp);
        }
        return [.. capabilities];
    }
}
