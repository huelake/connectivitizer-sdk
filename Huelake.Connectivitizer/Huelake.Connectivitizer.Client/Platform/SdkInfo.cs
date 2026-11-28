using System.Reflection;

namespace Huelake.Connectivitizer.Client.Platform;

/// <summary>What this library says about itself in <c>hello</c> (protocol section 8: <c>sdk</c>, <c>sdkVersion</c>, <c>protocol</c>).</summary>
internal static class SdkInfo
{
    public const string Name = "dotnet";

    /// <summary>The revision of the protocol document this library implements.</summary>
    public const int Protocol = 1;

    /// <summary>
    /// The package's version. The release pipeline stamps it (build/sdk/pack.sh: <c>-p:Version=…</c>, which becomes the
    /// informational version); local builds say <c>1.0.0-dev</c> (Package.props).
    /// </summary>
    public static string Version { get; } =
        typeof(SdkInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "0.0.0";
}
