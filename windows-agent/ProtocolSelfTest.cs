using System.Security.Cryptography;
using System.Text;

namespace VeyonMobileAgent;

internal static class ProtocolSelfTest
{
    public static int Run()
    {
        try
        {
            using var clientEphemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            using var agentEphemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            var clientPublic = clientEphemeral.ExportSubjectPublicKeyInfo();
            var agentPublic = agentEphemeral.ExportSubjectPublicKeyInfo();

            using var importedAgentPublic = ECDiffieHellman.Create();
            importedAgentPublic.ImportSubjectPublicKeyInfo(agentPublic, out var agentBytesRead);
            using var importedClientPublic = ECDiffieHellman.Create();
            importedClientPublic.ImportSubjectPublicKeyInfo(clientPublic, out var clientBytesRead);
            if (agentBytesRead != agentPublic.Length || clientBytesRead != clientPublic.Length)
                throw new CryptographicException("Unexpected ECDH public key encoding.");

            var clientSecret = clientEphemeral.DeriveRawSecretAgreement(importedAgentPublic.PublicKey);
            var agentSecret = agentEphemeral.DeriveRawSecretAgreement(importedClientPublic.PublicKey);
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(clientSecret, agentSecret))
                    throw new CryptographicException("ECDH peers derived different secrets.");

                var transcriptHash = SHA256.HashData(Encoding.UTF8.GetBytes("Veyon-Mobile protocol self-test transcript"));
                var info = Encoding.UTF8.GetBytes("Veyon-Mobile/relay/v1 key schedule");
                var clientMaterial = HKDF.DeriveKey(HashAlgorithmName.SHA256, clientSecret, 72, transcriptHash, info);
                var agentMaterial = HKDF.DeriveKey(HashAlgorithmName.SHA256, agentSecret, 72, transcriptHash, info);

                try
                {
                    if (!CryptographicOperations.FixedTimeEquals(clientMaterial, agentMaterial))
                        throw new CryptographicException("HKDF peers derived different key material.");

                    var sessionId = RandomNumberGenerator.GetBytes(16);
                    using var client = new SecureFrameCodec(sessionId,
                        clientMaterial.AsSpan(0, 32), clientMaterial.AsSpan(32, 4),
                        clientMaterial.AsSpan(36, 32), clientMaterial.AsSpan(68, 4));
                    using var agent = new SecureFrameCodec(sessionId,
                        agentMaterial.AsSpan(36, 32), agentMaterial.AsSpan(68, 4),
                        agentMaterial.AsSpan(0, 32), agentMaterial.AsSpan(32, 4));

                    var requestPayload = Encoding.UTF8.GetBytes("protocol-self-test request");
                    var requestFrame = client.Encrypt(1, requestPayload);
                    AssertFrame(agent.Decrypt(requestFrame), 1, 0, requestPayload);

                    var responsePayload = Encoding.UTF8.GetBytes("protocol-self-test response");
                    var responseFrame = agent.Encrypt(2, responsePayload);
                    AssertFrame(client.Decrypt(responseFrame), 2, 0, responsePayload);

                    var protectedPayload = Encoding.UTF8.GetBytes("tamper detection");
                    var protectedFrame = client.Encrypt(3, protectedPayload);
                    var tamperedFrame = protectedFrame.ToArray();
                    tamperedFrame[SecureFrameCodec.HeaderBytes] ^= 0x40;
                    ExpectFailure<CryptographicException>(() => agent.Decrypt(tamperedFrame));
                    AssertFrame(agent.Decrypt(protectedFrame), 3, 1, protectedPayload);
                    ExpectFailure<InvalidDataException>(() => agent.Decrypt(protectedFrame));

                    CryptographicOperations.ZeroMemory(sessionId);
                    Console.WriteLine("PASS: P-256 ECDH public-key exchange");
                    Console.WriteLine("PASS: HKDF-SHA-256 directional key material");
                    Console.WriteLine("PASS: AES-256-GCM encrypted frames in both directions");
                    Console.WriteLine("PASS: tamper detection and replay rejection");
                    return 0;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(clientMaterial);
                    CryptographicOperations.ZeroMemory(agentMaterial);
                    CryptographicOperations.ZeroMemory(transcriptHash);
                    CryptographicOperations.ZeroMemory(info);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(clientSecret);
                CryptographicOperations.ZeroMemory(agentSecret);
                CryptographicOperations.ZeroMemory(clientPublic);
                CryptographicOperations.ZeroMemory(agentPublic);
            }
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("Protocol self-test failed: " + exception.Message);
            return 1;
        }
    }

    private static void AssertFrame(DecryptedFrame actual, byte type, ulong sequence, byte[] payload)
    {
        if (actual.Type != type || actual.Sequence != sequence ||
            !CryptographicOperations.FixedTimeEquals(actual.Payload, payload))
            throw new CryptographicException("Decrypted frame did not match the expected content.");
        CryptographicOperations.ZeroMemory(actual.Payload);
    }

    private static void ExpectFailure<TException>(Action action) where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }
        throw new CryptographicException($"Expected {typeof(TException).Name} was not thrown.");
    }
}
