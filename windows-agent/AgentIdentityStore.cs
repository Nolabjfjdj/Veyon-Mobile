using System.Security.Cryptography;
using System.Text;

namespace VeyonMobileAgent;

internal static class AgentIdentityStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Veyon-Mobile-Agent-Identity-v1");

    public static void Ensure(AgentConfig config)
    {
        if (string.IsNullOrWhiteSpace(config.ProtectedIdentityPrivateKey))
        {
            if (!string.IsNullOrWhiteSpace(config.IdentityPublicKey))
                throw new InvalidDataException("Clé publique présente mais clé privée protégée absente.");

            using var generated = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var privateKey = generated.ExportPkcs8PrivateKey();
            try
            {
                var protectedKey = ProtectedData.Protect(privateKey, Entropy, DataProtectionScope.LocalMachine);
                config.ProtectedIdentityPrivateKey = Convert.ToBase64String(protectedKey);
                CryptographicOperations.ZeroMemory(protectedKey);
                config.IdentityPublicKey = ToBase64Url(generated.ExportSubjectPublicKeyInfo());
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privateKey);
            }
            return;
        }

        using var existing = OpenPrivateKey(config);
        var derivedPublicKey = ToBase64Url(existing.ExportSubjectPublicKeyInfo());
        if (string.IsNullOrWhiteSpace(config.IdentityPublicKey))
        {
            config.IdentityPublicKey = derivedPublicKey;
            return;
        }

        if (!CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(derivedPublicKey),
            Encoding.ASCII.GetBytes(config.IdentityPublicKey)))
            throw new CryptographicException("La clé publique ne correspond pas à la clé privée protégée.");
    }

    public static void ValidatePublicKey(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 512 ||
            value.Any(character => !char.IsAsciiLetterOrDigit(character) && character != '-' && character != '_'))
            throw new CryptographicException("Format de clé publique invalide.");

        var normalized = value.Replace('-', '+').Replace('_', '/');
        var bytes = Convert.FromBase64String(normalized + new string('=', (4 - normalized.Length % 4) % 4));
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(bytes, out var bytesRead);
            var parameters = key.ExportParameters(false);
            if (bytesRead != bytes.Length || key.KeySize != 256 ||
                parameters.Curve.Oid.Value != "1.2.840.10045.3.1.7")
                throw new CryptographicException("La clé publique doit être une clé ECDSA P-256 SPKI.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static ECDsa ImportPublicKey(string value)
    {
        ValidatePublicKey(value);
        var normalized = value.Replace('-', '+').Replace('_', '/');
        var bytes = Convert.FromBase64String(normalized + new string('=', (4 - normalized.Length % 4) % 4));
        try
        {
            var key = ECDsa.Create();
            try
            {
                key.ImportSubjectPublicKeyInfo(bytes, out var bytesRead);
                if (bytesRead != bytes.Length)
                    throw new CryptographicException("Format de clé publique invalide.");
                return key;
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static ECDsa OpenPrivateKey(AgentConfig config)
    {
        if (string.IsNullOrWhiteSpace(config.ProtectedIdentityPrivateKey))
            throw new InvalidDataException("Clé privée d'identité absente.");

        var protectedKey = Convert.FromBase64String(config.ProtectedIdentityPrivateKey);
        var privateKey = ProtectedData.Unprotect(protectedKey, Entropy, DataProtectionScope.LocalMachine);
        CryptographicOperations.ZeroMemory(protectedKey);

        try
        {
            var key = ECDsa.Create();
            try
            {
                key.ImportPkcs8PrivateKey(privateKey, out var bytesRead);
                if (bytesRead != privateKey.Length)
                    throw new CryptographicException("Format de clé privée invalide.");
                return key;
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKey);
        }
    }

    private static string ToBase64Url(byte[] value) =>
        Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
