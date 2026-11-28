namespace Huelake.Connectivitizer.Client;

/// <summary>What the library uses where an option is left unset.</summary>
public static class ConnectivitizerDefaults
{
    /// <summary>Base URL of the Connectivitizer API.</summary>
    public static Uri ApiUrl { get; } = new("https://api.connectivitizer.com/api/connectivitizer");
}
