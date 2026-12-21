using System.Security.Cryptography;
using System.Text;

namespace VeyonMobileAgent;

internal static class ProtocolSelfTest
{
    public static int Run()
    {
        try
        {
            TestPersistentAgentIdentity();
            TestAuthenticatedHandshake();
            TestCrossPlatformFrameVector();
            TestScreenFramePayload();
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

                    var otherSessionId = RandomNumberGenerator.GetBytes(16);
                    try
                    {
                        using var otherSession = new SecureFrameCodec(otherSessionId,
                            clientMaterial.AsSpan(36, 32), clientMaterial.AsSpan(68, 4),
                            clientMaterial.AsSpan(0, 32), clientMaterial.AsSpan(32, 4));
                        ExpectFailure<CryptographicException>(() => otherSession.Decrypt(requestFrame));
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(otherSessionId);
                    }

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
                    Console.WriteLine("PASS: session isolation, tamper detection and replay rejection");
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

    private static void TestCrossPlatformFrameVector()
    {
        var sessionId = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();
        var key = Enumerable.Repeat((byte)0x11, 32).ToArray();
        var sendPrefix = new byte[] { 1, 2, 3, 4 };
        var receivePrefix = new byte[] { 5, 6, 7, 8 };
        var payload = Encoding.UTF8.GetBytes("Veyon Mobile relay test");
        var expected = Convert.FromHexString(
            "0110000102030405060708090a0b0c0d0e0f00000000000000001ac8e63fadcdf8b72a63071dc7e8efd78a2bb4d61ff75ec574514eebad8619b96d7a7ef34555f5");

        try
        {
            using var sender = new SecureFrameCodec(
                sessionId, key, sendPrefix, key, receivePrefix);
            var actual = sender.Encrypt(0x10, payload);
            if (!CryptographicOperations.FixedTimeEquals(actual, expected))
                throw new CryptographicException("Windows frame does not match the shared iOS interoperability vector.");

            using var receiver = new SecureFrameCodec(
                sessionId, key, receivePrefix, key, sendPrefix);
            var decoded = receiver.Decrypt(expected);
            AssertFrame(decoded, 0x10, 0, payload);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sessionId);
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(sendPrefix);
            CryptographicOperations.ZeroMemory(receivePrefix);
            CryptographicOperations.ZeroMemory(payload);
            CryptographicOperations.ZeroMemory(expected);
        }

        Console.WriteLine("PASS: shared iOS/Windows AES-256-GCM frame vector");
    }

    private static void TestScreenFramePayload()
    {
        var jpeg = new byte[] { 0xff, 0xd8, 0x01, 0x02, 0xff, 0xd9 };
        var payload = ScreenFramePayload.Encode(1920, 1080, jpeg);
        try
        {
            var parsed = ScreenFramePayload.Parse(payload);
            if (parsed.Width != 1920 || parsed.Height != 1080 ||
                !CryptographicOperations.FixedTimeEquals(parsed.Jpeg, jpeg))
                throw new CryptographicException("Screen frame payload did not round-trip.");

            ExpectFailure<InvalidDataException>(() => ScreenFramePayload.Encode(9000, 9000, jpeg));
            var invalidJpeg = new byte[] { 0, 1, 2, 3 };
            ExpectFailure<InvalidDataException>(() => ScreenFramePayload.Encode(100, 100, invalidJpeg));
            CryptographicOperations.ZeroMemory(parsed.Jpeg);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jpeg);
            CryptographicOperations.ZeroMemory(payload);
        }

        Console.WriteLine("PASS: screen-frame dimensions and JPEG payload validation");
    }

    private static void TestAuthenticatedHandshake()
    {
        const long accountId = 42;
        const string deviceId = "a18d50ca-6b62-4d3e-9e3b-0c3f56a2f6d1";
        using var accountIdentity = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var agentIdentity = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var mobile = RelayHandshake.CreateMobileHello(accountId, deviceId, accountIdentity);
        using var agent = RelayHandshake.AcceptMobileHello(
            mobile.Hello, accountId, deviceId, accountIdentity, agentIdentity);

        using var agentPublic = ECDsa.Create();
        var agentPublicBytes = agentIdentity.ExportSubjectPublicKeyInfo();
        try
        {
            agentPublic.ImportSubjectPublicKeyInfo(agentPublicBytes, out var bytesRead);
            if (bytesRead != agentPublicBytes.Length)
                throw new CryptographicException("Invalid agent identity SPKI.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(agentPublicBytes);
        }

        using var mobileCodec = RelayHandshake.CompleteAgentResponse(
            mobile, agent.Response, agentPublic, out var mobileTranscriptHash);
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(mobileTranscriptHash, agent.TranscriptHash))
                throw new CryptographicException("Handshake transcript hashes differ.");

            var mobileConfirmation = RelayHandshake.CreateKeyConfirmation(mobileCodec, 0x01, mobileTranscriptHash);
            try
            {
                RelayHandshake.VerifyKeyConfirmation(agent.Codec, mobileConfirmation, 0x01, agent.TranscriptHash);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(mobileConfirmation);
            }

            var agentConfirmation = RelayHandshake.CreateKeyConfirmation(agent.Codec, 0x02, agent.TranscriptHash);
            try
            {
                RelayHandshake.VerifyKeyConfirmation(mobileCodec, agentConfirmation, 0x02, mobileTranscriptHash);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(agentConfirmation);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mobileTranscriptHash);
        }

        Console.WriteLine("PASS: signed mobile and agent handshake");
        Console.WriteLine("PASS: transcript-bound ECDH and HKDF key agreement");
        Console.WriteLine("PASS: mutual encrypted key confirmation");
    }

    private static void TestPersistentAgentIdentity()
    {
        var config = new AgentConfig();
        AgentIdentityStore.Ensure(config);
        if (string.IsNullOrWhiteSpace(config.IdentityPublicKey) ||
            string.IsNullOrWhiteSpace(config.ProtectedIdentityPrivateKey))
            throw new CryptographicException("Agent identity key was not created.");

        var firstPublicKey = config.IdentityPublicKey;
        var publicKeyBytes = Convert.FromBase64String(
            firstPublicKey.Replace('-', '+').Replace('_', '/') +
            new string('=', (4 - firstPublicKey.Length % 4) % 4));
        var payload = Encoding.UTF8.GetBytes("Veyon-Mobile agent identity self-test");

        try
        {
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(publicKeyBytes, out var bytesRead);
            if (bytesRead != publicKeyBytes.Length)
                throw new CryptographicException("Invalid agent identity public key.");

            using (var signer = AgentIdentityStore.OpenPrivateKey(config))
            {
                var signature = signer.SignData(payload, HashAlgorithmName.SHA256);
                try
                {
                    if (!verifier.VerifyData(payload, signature, HashAlgorithmName.SHA256))
                        throw new CryptographicException("Agent identity signature verification failed.");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(signature);
                }
            }

            AgentIdentityStore.Ensure(config);
            if (config.IdentityPublicKey != firstPublicKey)
                throw new CryptographicException("Agent identity changed after reload.");

            using var reloadedSigner = AgentIdentityStore.OpenPrivateKey(config);
            var reloadedSignature = reloadedSigner.SignData(payload, HashAlgorithmName.SHA256);
            try
            {
                if (!verifier.VerifyData(payload, reloadedSignature, HashAlgorithmName.SHA256))
                    throw new CryptographicException("Reloaded agent identity could not sign.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(reloadedSignature);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(publicKeyBytes);
            CryptographicOperations.ZeroMemory(payload);
        }

        Console.WriteLine("PASS: persistent P-256 agent identity protected with Windows DPAPI");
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
