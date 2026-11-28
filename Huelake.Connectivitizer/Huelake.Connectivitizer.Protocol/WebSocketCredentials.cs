namespace Huelake.Connectivitizer.Protocol;

/// <summary>
/// Credentials of a WebSocket request carried in <c>Sec-WebSocket-Protocol</c> instead of request headers (protocol
/// sections 3.1 and 8): a browser's WebSocket can set no other header. The client offers <see cref="Protocol"/>, the
/// token as <see cref="BearerPrefix"/> followed by the token and, on the relay, its role as <see cref="RolePrefix"/>
/// followed by the role. The server answers with <see cref="Protocol"/> alone, never with the value holding the token.
/// The headers win where a request carries both.
/// </summary>
public static class WebSocketCredentials
{
    public const string Protocol = "cz.v1";
    public const string BearerPrefix = "cz.bearer.";
    public const string RolePrefix = "cz.role.";

    /// <summary>The values of the request's <c>Sec-WebSocket-Protocol</c> headers, split at commas.</summary>
    public static IEnumerable<string> Values(IEnumerable<string?> headerValues)
        => headerValues.SelectMany(value => (value ?? "").Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));

    /// <summary>The token offered as <c>cz.bearer.&lt;token&gt;</c>, or null.</summary>
    public static string? Bearer(IEnumerable<string?> headerValues) => After(headerValues, BearerPrefix);

    /// <summary>The role offered as <c>cz.role.&lt;role&gt;</c>, or null.</summary>
    public static string? Role(IEnumerable<string?> headerValues) => After(headerValues, RolePrefix);

    /// <summary>Whether the client offered <see cref="Protocol"/>: then the server must select it.</summary>
    public static bool Offered(IEnumerable<string?> headerValues) => Values(headerValues).Contains(Protocol, StringComparer.Ordinal);

    private static string? After(IEnumerable<string?> headerValues, string prefix)
        => Values(headerValues).FirstOrDefault(value => value.StartsWith(prefix, StringComparison.Ordinal) && value.Length > prefix.Length)?[prefix.Length..];
}
