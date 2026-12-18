using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace VeyonMobileAgent;

internal sealed class AgentConfig
{
    public string Server { get; set; } = "";
    public string DeviceId { get; set; } = "";
    public string DeviceName { get; set; } = "";
    public string ProtectedToken { get; set; } = "";
    public string ProtectedIdentityPrivateKey { get; set; } = "";
    public string IdentityPublicKey { get; set; } = "";
    public string AccountIdentityPublicKey { get; set; } = "";
    public long OwnerAccountId { get; set; }
}

internal static class AgentConfigStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Veyon-Mobile-Agent-Token-v1");
    private static readonly string DirectoryPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "Veyon-Mobile");
    private static readonly string ConfigPath = Path.Combine(DirectoryPath, "agent.json");

    public static string ProtectToken(string token)
    {
        var encrypted = ProtectedData.Protect(
            Encoding.UTF8.GetBytes(token),
            Entropy,
            DataProtectionScope.LocalMachine);
        return Convert.ToBase64String(encrypted);
    }

    public static string UnprotectToken(string protectedToken)
    {
        var clear = ProtectedData.Unprotect(
            Convert.FromBase64String(protectedToken),
            Entropy,
            DataProtectionScope.LocalMachine);
        return Encoding.UTF8.GetString(clear);
    }

    public static void Save(AgentConfig config)
    {
        Directory.CreateDirectory(DirectoryPath);
        RestrictAcl(DirectoryPath, true);
        var temporaryPath = ConfigPath + ".tmp";
        File.WriteAllText(temporaryPath, JsonSerializer.Serialize(config), new UTF8Encoding(false));
        RestrictAcl(temporaryPath, false);
        File.Move(temporaryPath, ConfigPath, true);
        RestrictAcl(ConfigPath, false);
    }

    public static AgentConfig Load()
    {
        if (!File.Exists(ConfigPath))
            throw new FileNotFoundException("Agent non associé. Lance d'abord la commande enroll.");
        RestrictAcl(DirectoryPath, true);
        RestrictAcl(ConfigPath, false);
        var config = JsonSerializer.Deserialize<AgentConfig>(File.ReadAllText(ConfigPath))
            ?? throw new InvalidDataException("Configuration agent invalide.");
        if (!Uri.TryCreate(config.Server, UriKind.Absolute, out var server) ||
            server.Scheme != Uri.UriSchemeHttps ||
            !Guid.TryParse(config.DeviceId, out _) ||
            string.IsNullOrWhiteSpace(config.ProtectedToken))
            throw new InvalidDataException("Configuration agent invalide.");
        return config;
    }

    private static void RestrictAcl(string path, bool directory)
    {
        var arguments = new List<string>
        {
            path,
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F"
        };
        if (directory)
        {
            arguments.Add("/T");
            arguments.Add("/C");
        }

        using var process = new System.Diagnostics.Process
        {
            StartInfo = new System.Diagnostics.ProcessStartInfo
            {
                FileName = "icacls.exe",
                UseShellExecute = false,
                RedirectStandardError = true,
                CreateNoWindow = true
            }
        };
        foreach (var argument in arguments) process.StartInfo.ArgumentList.Add(argument);
        process.Start();
        var error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        if (process.ExitCode != 0)
            throw new UnauthorizedAccessException("Impossible de protéger les fichiers de configuration : " + error);
    }
}
