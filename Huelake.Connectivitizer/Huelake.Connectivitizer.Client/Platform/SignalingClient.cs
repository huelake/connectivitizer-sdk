using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Huelake.Connectivitizer.Protocol;

namespace Huelake.Connectivitizer.Client.Platform;

/// <summary>
/// One connection to the signaling channel of the control plane. Carries presence, connection
/// requests and revocations - never application data.
/// </summary>
internal sealed class SignalingClient : IAsyncDisposable
{
    private const int MaxMessageBytes = 64 * 1024;

    private readonly ClientWebSocket _socket = new();
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly ConcurrentDictionary<string, TaskCompletionSource<SignalEnvelope>> _pending = new(StringComparer.Ordinal);
    private readonly CancellationTokenSource _stop = new();
    private readonly TaskCompletionSource<string> _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Task? _receiveLoop;
    private long _nextId;

    /// <summary>
    /// Message types the control plane refused with <c>RATE_LIMITED</c>, and when (<see cref="Environment.TickCount64"/>)
    /// one may be sent again (protocol section 8).
    /// </summary>
    private readonly ConcurrentDictionary<string, long> _notBefore = new(StringComparer.Ordinal);

    /// <summary>How often a request refused with <c>RATE_LIMITED</c> is sent again after its <c>retryAfter</c>.</summary>
    private const int RateLimitedRetries = 3;
    private int _disposed;

    /// <summary>Called for every message that is not the reply to a request made through <see cref="RequestAsync{TRequest}"/>.</summary>
    public Func<SignalEnvelope, Task>? OnMessage { get; set; }

    /// <summary>Completes with an error code when the connection has ended.</summary>
    public Task<string> Closed => _closed.Task;

    public SignalWelcome? Welcome { get; private set; }

    /// <summary>
    /// Connects, authenticates with the machine token and exchanges hello/welcome. A refusal is a
    /// <see cref="PlatformException"/>: <c>UNAUTHENTICATED</c> when the WebSocket request was answered
    /// with 401, and with <see cref="PlatformException.RetryAfter"/> set when the control plane named a
    /// delay (a 503 with <c>Retry-After</c>, or <c>retryAfter</c> in the <c>error</c> reply to hello).
    /// </summary>
    public async Task ConnectAsync(Uri signalUrl, string accessToken, SignalHello hello, CancellationToken cancellationToken, string? gatewaySecret = null)
    {
        _socket.Options.SetRequestHeader("Authorization", "Bearer " + accessToken);
        if (gatewaySecret is not null)
        {
            _socket.Options.SetRequestHeader(SignalingHeaders.GatewaySecret, gatewaySecret);
        }
        _socket.Options.KeepAliveInterval = TimeSpan.FromSeconds(25);
        // So that a refused WebSocket request tells its status and Retry-After.
        _socket.Options.CollectHttpResponseDetails = true;
        try
        {
            await _socket.ConnectAsync(signalUrl, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is WebSocketException or IOException or HttpRequestException)
        {
            throw _socket.HttpStatusCode switch
            {
                System.Net.HttpStatusCode.Unauthorized => new PlatformException(ErrorCodes.Unauthenticated, $"The signaling channel at {signalUrl} did not accept the access token.", ex),
                System.Net.HttpStatusCode.ServiceUnavailable => new PlatformException(ErrorCodes.SignalingUnavailable, $"The signaling channel at {signalUrl} is busy.", ex)
                {
                    RetryAfter = RetryAfterHeader(_socket.HttpResponseHeaders),
                },
                _ => new PlatformException(ErrorCodes.SignalingUnavailable, $"The signaling channel at {signalUrl} could not be reached.", ex),
            };
        }

        _receiveLoop = Task.Run(ReceiveLoopAsync);
        SignalEnvelope reply = await RequestAsync(SignalTypes.Hello, WithLibrary(JsonSerializer.SerializeToElement(hello, ProtocolJsonContext.Default.SignalHello)),
            HelloTimeout, cancellationToken).ConfigureAwait(false);
        Welcome = Read(reply, SignalTypes.Welcome, ProtocolJsonContext.Default.SignalWelcome);
    }

    /// <summary>How long the control plane has to answer hello (protocol section 8.1: no welcome within 10 s is a failed attempt).</summary>
    internal static readonly TimeSpan HelloTimeout = TimeSpan.FromSeconds(10);

    /// <summary>The hello with what this library says about itself: <c>sdk</c>, <c>sdkVersion</c> and <c>protocol</c>.</summary>
    internal static JsonElement WithLibrary(JsonElement hello)
    {
        var buffer = new System.Buffers.ArrayBufferWriter<byte>();
        using (var json = new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();
            foreach (JsonProperty property in hello.EnumerateObject())
            {
                if (property.Name is not ("sdk" or "sdkVersion" or "protocol"))
                {
                    property.WriteTo(json);
                }
            }
            json.WriteString("sdk", SdkInfo.Name);
            json.WriteString("sdkVersion", SdkInfo.Version);
            json.WriteNumber("protocol", SdkInfo.Protocol);
            json.WriteEndObject();
        }
        using JsonDocument document = JsonDocument.Parse(buffer.WrittenMemory);
        return document.RootElement.Clone();
    }

    private static TimeSpan? RetryAfterHeader(IReadOnlyDictionary<string, IEnumerable<string>>? headers)
    {
        if (headers is null)
        {
            return null;
        }
        foreach ((string name, IEnumerable<string> values) in headers)
        {
            if (name.Equals("Retry-After", StringComparison.OrdinalIgnoreCase)
                && System.Net.Http.Headers.RetryConditionHeaderValue.TryParse(values.FirstOrDefault(), out System.Net.Http.Headers.RetryConditionHeaderValue? parsed))
            {
                return PlatformApi.RetryAfterOf(parsed);
            }
        }
        return null;
    }

    /// <summary>Sends a message and waits for the message that answers it. An <c>error</c> answer is thrown.</summary>
    public Task<SignalEnvelope> RequestAsync<TRequest>(string type, TRequest data, JsonTypeInfo<TRequest> typeInfo, TimeSpan timeout, CancellationToken cancellationToken)
        => RequestAsync(type, JsonSerializer.SerializeToElement(data, typeInfo), timeout, cancellationToken);

    private async Task<SignalEnvelope> RequestAsync(string type, JsonElement data, TimeSpan timeout, CancellationToken cancellationToken)
    {
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                return await RequestOnceAsync(type, data, timeout, cancellationToken).ConfigureAwait(false);
            }
            catch (PlatformException ex) when (ex.ErrorCode == ErrorCodes.RateLimited && attempt < RateLimitedRetries
                && ex.RetryAfter is { } wait && wait <= TimeSpan.FromSeconds(30))
            {
                // Sent too often for now: SendAsync waits until the control plane takes this type again, then it goes again.
            }
        }
    }

    private async Task<SignalEnvelope> RequestOnceAsync(string type, JsonElement data, TimeSpan timeout, CancellationToken cancellationToken)
    {
        string id = Interlocked.Increment(ref _nextId).ToString();
        var pending = new TaskCompletionSource<SignalEnvelope>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = pending;
        try
        {
            // A request made while the platform is closing the channel fails with the reason it gives
            // (a revoked credential, say), not as if the platform could not be reached.
            if (_closed.Task.IsCompleted)
            {
                throw ClosedException(_closed.Task.Result);
            }
            try
            {
                await SendAsync(type, data, id, cancellationToken).ConfigureAwait(false);
            }
            catch (PlatformException) when (_closed.Task.IsCompleted)
            {
                throw ClosedException(_closed.Task.Result);
            }
            SignalEnvelope reply;
            try
            {
                reply = await pending.Task.WaitAsync(timeout, cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                throw new PlatformException(ErrorCodes.SignalingTimeout, $"The control plane did not answer '{type}' in time.");
            }

            if (reply.Type == SignalTypes.Error)
            {
                SignalError? error = reply.Data?.Deserialize(ProtocolJsonContext.Default.SignalError);
                string code = error?.Code ?? ErrorCodes.InvalidRequest;
                TimeSpan? retryAfter = RetryAfterMember(reply.Data);
                if (code == ErrorCodes.RateLimited)
                {
                    NoteRateLimited(type, retryAfter);
                }
                throw new PlatformException(code, error?.Message ?? $"The control plane refused '{type}' ({code}).") { RetryAfter = retryAfter, MinProtocol = MinProtocolMember(reply.Data) };
            }
            return reply;
        }
        finally
        {
            _pending.TryRemove(id, out _);
        }
    }

    /// <summary>The <c>retryAfter</c> (seconds) of an <c>error</c>, which a control plane that is busy sends in reply to hello.</summary>
    private static TimeSpan? RetryAfterMember(JsonElement? data)
        => data is { ValueKind: JsonValueKind.Object } error && error.TryGetProperty("retryAfter", out JsonElement value)
            && value.ValueKind == JsonValueKind.Number && value.TryGetDouble(out double seconds) && seconds > 0 && seconds < 24 * 3600
            ? TimeSpan.FromSeconds(seconds)
            : null;

    /// <summary>The <c>minProtocol</c> of a <c>PROTOCOL_UNSUPPORTED</c> reply to hello: the revision the platform needs.</summary>
    private static int? MinProtocolMember(JsonElement? data)
        => data is { ValueKind: JsonValueKind.Object } error && error.TryGetProperty("minProtocol", out JsonElement value)
            && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int revision) && revision > 0
            ? revision
            : null;

    public Task SendAsync<T>(string type, T data, JsonTypeInfo<T> typeInfo, string? id = null, CancellationToken cancellationToken = default)
        => SendAsync(type, JsonSerializer.SerializeToElement(data, typeInfo), id, cancellationToken);

    /// <summary>The control plane refused a message of this type as too frequent: none goes out before <paramref name="retryAfter"/>.</summary>
    private void NoteRateLimited(string type, TimeSpan? retryAfter)
    {
        // Plus a random 0 to 25 %, so that the endpoints refused together do not come back together.
        TimeSpan wait = (retryAfter ?? TimeSpan.FromSeconds(1)) * (1 + Random.Shared.NextDouble() / 4);
        _notBefore[type] = Environment.TickCount64 + (long)Math.Min(wait.TotalMilliseconds, 3_600_000);
    }

    private async Task SendAsync(string type, JsonElement data, string? id, CancellationToken cancellationToken)
    {
        if (_notBefore.TryGetValue(type, out long notBefore) && notBefore - Environment.TickCount64 is var left && left > 0)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(left), cancellationToken).ConfigureAwait(false);
        }
        var envelope = new SignalEnvelope { Type = type, Id = id, Data = data };
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(envelope, ProtocolJsonContext.Default.SignalEnvelope);
        await _sendLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await _socket.SendAsync(bytes, WebSocketMessageType.Text, endOfMessage: true, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is WebSocketException or ObjectDisposedException or InvalidOperationException)
        {
            throw new PlatformException(ErrorCodes.SignalingUnavailable, "The signaling channel is closed.", ex);
        }
        finally
        {
            _sendLock.Release();
        }
    }

    private static PlatformException ClosedException(string reason)
        => new(reason, reason == ErrorCodes.SignalingUnavailable ? "The signaling channel closed." : $"The control plane closed the signaling channel ({reason}).");

    public static T Read<T>(SignalEnvelope envelope, string expectedType, JsonTypeInfo<T> typeInfo) where T : class
        => envelope.Type == expectedType && envelope.Data?.Deserialize(typeInfo) is { } value
            ? value
            : throw new PlatformException(ErrorCodes.InvalidRequest, $"Expected '{expectedType}' but received '{envelope.Type}'.");

    private async Task ReceiveLoopAsync()
    {
        byte[] buffer = new byte[MaxMessageBytes];
        string reason = ErrorCodes.SignalingUnavailable;
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                int length = 0;
                ValueWebSocketReceiveResult result;
                do
                {
                    result = await _socket.ReceiveAsync(buffer.AsMemory(length), _stop.Token).ConfigureAwait(false);
                    length += result.Count;
                }
                while (!result.EndOfMessage && length < buffer.Length);

                if (result.MessageType == WebSocketMessageType.Close)
                {
                    // The control plane names its reason (for example a revoked device) in the close frame.
                    reason = _socket.CloseStatusDescription is { Length: > 0 } described ? described : ErrorCodes.SignalingUnavailable;
                    break;
                }

                SignalEnvelope? envelope;
                try
                {
                    envelope = JsonSerializer.Deserialize(buffer.AsSpan(0, length), ProtocolJsonContext.Default.SignalEnvelope);
                }
                catch (JsonException)
                {
                    continue;
                }
                if (envelope is null)
                {
                    continue;
                }

                if (envelope.ReplyTo is { } replyTo && _pending.TryGetValue(replyTo, out TaskCompletionSource<SignalEnvelope>? waiter))
                {
                    waiter.TrySetResult(envelope);
                }
                else if (envelope.Type == SignalTypes.Error && envelope.Data is { ValueKind: JsonValueKind.Object } refused
                    && refused.TryGetProperty("code", out JsonElement refusedCode) && refusedCode.ValueKind == JsonValueKind.String && refusedCode.GetString() == ErrorCodes.RateLimited
                    && refused.TryGetProperty("type", out JsonElement refusedType) && refusedType.ValueKind == JsonValueKind.String && refusedType.GetString() is { Length: > 0 } limitedType)
                {
                    // A message without an id (session.update, path.*) was refused: the next one of its type waits.
                    NoteRateLimited(limitedType, RetryAfterMember(envelope.Data));
                }
                else if (OnMessage is { } handler)
                {
                    // Handlers run on their own so that a slow one cannot stall the channel.
                    _ = Task.Run(() => handler(envelope));
                }
            }
        }
        catch (Exception ex) when (ex is WebSocketException or OperationCanceledException or IOException or ObjectDisposedException)
        {
        }
        finally
        {
            _closed.TrySetResult(reason);
            foreach (TaskCompletionSource<SignalEnvelope> waiter in _pending.Values)
            {
                waiter.TrySetException(ClosedException(reason));
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }
        if (_socket.State == WebSocketState.Open)
        {
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                await _sendLock.WaitAsync(timeout.Token).ConfigureAwait(false);
                try
                {
                    await _socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, timeout.Token).ConfigureAwait(false);
                }
                finally
                {
                    _sendLock.Release();
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or ObjectDisposedException or IOException)
            {
            }
        }

        await _stop.CancelAsync().ConfigureAwait(false);
        if (_receiveLoop is { } loop)
        {
            try
            {
                await loop.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
            }
        }
        _socket.Dispose();
        _stop.Dispose();
        _closed.TrySetResult(ErrorCodes.SessionClosed);
    }
}
