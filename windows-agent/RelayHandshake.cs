using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace VeyonMobileAgent;

internal sealed class MobileHandshakeState : IDisposable
{
    public byte[] Hello { get; }
    public byte[] SessionId { get; }
    public byte[] Nonce { get; }
    public ECDiffieHellman EphemeralKey { get; }

    internal MobileHandshakeState(byte[] hello, byte[] sessionId, byte[] nonce, ECDiffieHellman ephemeralKey)
    {
        Hello = hello;
        SessionId = sessionId;
        Nonce = nonce;
        EphemeralKey = ephemeralKey;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(Hello);
        CryptographicOperations.ZeroMemory(SessionId);
        CryptographicOperations.ZeroMemory(Nonce);
        EphemeralKey.Dispose();
    }
}

internal sealed class AgentHandshakeState : IDisposable
{
    public byte[] Response { get; }
    public byte[] TranscriptHash { get; }
    public SecureFrameCodec Codec { get; }

    internal AgentHandshakeState(byte[] response, byte[] transcriptHash, SecureFrameCodec codec)
    {
        Response = response;
        TranscriptHash = transcriptHash;
        Codec = codec;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(Response);
        CryptographicOperations.ZeroMemory(TranscriptHash);
        Codec.Dispose();
    }
}

internal static class RelayHandshake
{
    private const byte Version = 1;
    private const byte MobileHelloType = 0x01;
    private const byte AgentResponseType = 0x02;
    private const byte ConfirmationType = 0x03;
    private const int SessionIdBytes = 16;
    private const int NonceBytes = 32;
    private const int MaximumSpkiBytes = 512;
    private const int MinimumSignatureBytes = 8;
    private const int MaximumSignatureBytes = 128;
    private static readonly byte[] MobileDomain = Encoding.UTF8.GetBytes("Veyon-Mobile/relay/v1/mobile-hello");
    private static readonly byte[] AgentDomain = Encoding.UTF8.GetBytes("Veyon-Mobile/relay/v1/agent-response");
    private static readonly byte[] KeyScheduleInfo = Encoding.UTF8.GetBytes("Veyon-Mobile/relay/v1 key schedule");

    public static MobileHandshakeState CreateMobileHello(
        long accountId,
        string deviceId,
        ECDsa mobileIdentity)
    {
        if (accountId < 1)
            throw new ArgumentOutOfRangeException(nameof(accountId));
        var canonicalDeviceId = CanonicalDeviceId(deviceId);
        var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var ephemeralSpki = ephemeral.ExportSubjectPublicKeyInfo();
        if (ephemeralSpki.Length is < 1 or > MaximumSpkiBytes)
            throw new CryptographicException("Invalid ephemeral public key length.");

        var sessionId = RandomNumberGenerator.GetBytes(SessionIdBytes);
        var nonce = RandomNumberGenerator.GetBytes(NonceBytes);
        var prefix = new byte[1 + 1 + 8 + 36 + SessionIdBytes + NonceBytes + 2 + ephemeralSpki.Length];
        var offset = 0;
        prefix[offset++] = MobileHelloType;
        prefix[offset++] = Version;
        BinaryPrimitives.WriteUInt64BigEndian(prefix.AsSpan(offset, 8), checked((ulong)accountId));
        offset += 8;
        Encoding.ASCII.GetBytes(canonicalDeviceId, prefix.AsSpan(offset, 36));
        offset += 36;
        sessionId.CopyTo(prefix, offset);
        offset += SessionIdBytes;
        nonce.CopyTo(prefix, offset);
        offset += NonceBytes;
        BinaryPrimitives.WriteUInt16BigEndian(prefix.AsSpan(offset, 2), checked((ushort)ephemeralSpki.Length));
        offset += 2;
        ephemeralSpki.CopyTo(prefix, offset);

        var signed = Join(MobileDomain, prefix);
        byte[] signature;
        try
        {
            signature = mobileIdentity.SignData(
                signed, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signed);
            CryptographicOperations.ZeroMemory(ephemeralSpki);
        }

        try
        {
            ValidateSignatureLength(signature.Length);
            var hello = Join(prefix, UInt16Bytes(signature.Length), signature);
            var state = new MobileHandshakeState(hello, sessionId, nonce, ephemeral);
            ephemeral = null!;
            return state;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(sessionId);
            CryptographicOperations.ZeroMemory(nonce);
            ephemeral?.Dispose();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(prefix);
            CryptographicOperations.ZeroMemory(signature);
            CryptographicOperations.ZeroMemory(ephemeralSpki);
        }
    }

    public static AgentHandshakeState AcceptMobileHello(
        ReadOnlySpan<byte> hello,
        long expectedAccountId,
        string expectedDeviceId,
        ECDsa accountIdentityPublicKey,
        ECDsa agentIdentityPrivateKey)
    {
        var parsed = ParseMobileHello(hello);
        if (parsed.AccountId != checked((ulong)expectedAccountId) ||
            !string.Equals(parsed.DeviceId, CanonicalDeviceId(expectedDeviceId), StringComparison.Ordinal))
            throw new CryptographicException("Handshake identity mismatch.");

        var mobileSigned = Join(MobileDomain, hello[..parsed.SignaturePrefixLength].ToArray());
        try
        {
            if (!accountIdentityPublicKey.VerifyData(
                mobileSigned, parsed.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
                throw new CryptographicException("Mobile identity signature is invalid.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mobileSigned);
        }

        using var mobileEphemeral = ECDiffieHellman.Create();
        mobileEphemeral.ImportSubjectPublicKeyInfo(parsed.EphemeralSpki, out var read);
        if (read != parsed.EphemeralSpki.Length || !IsP256(mobileEphemeral))
            throw new CryptographicException("Mobile ephemeral key must be P-256.");

        using var agentEphemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var agentSpki = agentEphemeral.ExportSubjectPublicKeyInfo();
        var agentNonce = RandomNumberGenerator.GetBytes(NonceBytes);
        var responsePrefix = new byte[1 + 1 + 8 + 36 + SessionIdBytes + NonceBytes * 2 + 2 + parsed.EphemeralSpki.Length + 2 + agentSpki.Length];
        var offset = 0;
        responsePrefix[offset++] = AgentResponseType;
        responsePrefix[offset++] = Version;
        BinaryPrimitives.WriteUInt64BigEndian(responsePrefix.AsSpan(offset, 8), parsed.AccountId);
        offset += 8;
        Encoding.ASCII.GetBytes(parsed.DeviceId, responsePrefix.AsSpan(offset, 36));
        offset += 36;
        parsed.SessionId.CopyTo(responsePrefix, offset);
        offset += SessionIdBytes;
        parsed.MobileNonce.CopyTo(responsePrefix, offset);
        offset += NonceBytes;
        agentNonce.CopyTo(responsePrefix, offset);
        offset += NonceBytes;
        BinaryPrimitives.WriteUInt16BigEndian(responsePrefix.AsSpan(offset, 2), checked((ushort)parsed.EphemeralSpki.Length));
        offset += 2;
        parsed.EphemeralSpki.CopyTo(responsePrefix, offset);
        offset += parsed.EphemeralSpki.Length;
        BinaryPrimitives.WriteUInt16BigEndian(responsePrefix.AsSpan(offset, 2), checked((ushort)agentSpki.Length));
        offset += 2;
        agentSpki.CopyTo(responsePrefix, offset);

        var signedResponse = Join(AgentDomain, hello.ToArray(), responsePrefix);
        byte[] signature;
        try
        {
            signature = agentIdentityPrivateKey.SignData(
                signedResponse, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signedResponse);
        }

        byte[]? response = null;
        byte[]? transcript = null;
        byte[]? secret = null;
        byte[]? material = null;
        try
        {
            ValidateSignatureLength(signature.Length);
            response = Join(responsePrefix, UInt16Bytes(signature.Length), signature);
            transcript = Join(hello.ToArray(), response);
            var transcriptHash = SHA256.HashData(transcript);
            secret = agentEphemeral.DeriveRawSecretAgreement(mobileEphemeral.PublicKey);
            material = HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 72, transcriptHash, KeyScheduleInfo);
            var codec = new SecureFrameCodec(parsed.SessionId,
                material.AsSpan(36, 32), material.AsSpan(68, 4),
                material.AsSpan(0, 32), material.AsSpan(32, 4));
            return new AgentHandshakeState(response, transcriptHash, codec);
        }
        catch
        {
            if (response is not null) CryptographicOperations.ZeroMemory(response);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(parsed.SessionId);
            CryptographicOperations.ZeroMemory(parsed.MobileNonce);
            CryptographicOperations.ZeroMemory(parsed.EphemeralSpki);
            CryptographicOperations.ZeroMemory(parsed.Signature);
            CryptographicOperations.ZeroMemory(agentSpki);
            CryptographicOperations.ZeroMemory(agentNonce);
            CryptographicOperations.ZeroMemory(responsePrefix);
            CryptographicOperations.ZeroMemory(signature);
            if (transcript is not null) CryptographicOperations.ZeroMemory(transcript);
            if (secret is not null) CryptographicOperations.ZeroMemory(secret);
            if (material is not null) CryptographicOperations.ZeroMemory(material);
        }
    }

    public static SecureFrameCodec CompleteAgentResponse(
        MobileHandshakeState mobile,
        ReadOnlySpan<byte> response,
        ECDsa agentIdentityPublicKey,
        out byte[] transcriptHash)
    {
        var parsed = ParseAgentResponse(response);
        try
        {
            var hello = ParseMobileHello(mobile.Hello);
            if (parsed.AccountId != hello.AccountId ||
                parsed.DeviceId != hello.DeviceId ||
                !CryptographicOperations.FixedTimeEquals(parsed.SessionId, mobile.SessionId) ||
                !CryptographicOperations.FixedTimeEquals(parsed.MobileNonce, mobile.Nonce) ||
                !CryptographicOperations.FixedTimeEquals(parsed.MobileEphemeralSpki, hello.EphemeralSpki))
                throw new CryptographicException("Agent handshake response does not match the mobile hello.");

            var signed = Join(AgentDomain, mobile.Hello, response[..parsed.SignaturePrefixLength].ToArray());
            try
            {
                if (!agentIdentityPublicKey.VerifyData(
                    signed, parsed.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
                    throw new CryptographicException("Agent identity signature is invalid.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(signed);
            }

            using var agentEphemeral = ECDiffieHellman.Create();
            agentEphemeral.ImportSubjectPublicKeyInfo(parsed.AgentEphemeralSpki, out var read);
            if (read != parsed.AgentEphemeralSpki.Length || !IsP256(agentEphemeral))
                throw new CryptographicException("Agent ephemeral key must be P-256.");

            var transcript = Join(mobile.Hello, response.ToArray());
            transcriptHash = SHA256.HashData(transcript);
            CryptographicOperations.ZeroMemory(transcript);
            var secret = mobile.EphemeralKey.DeriveRawSecretAgreement(agentEphemeral.PublicKey);
            try
            {
                var material = HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 72, transcriptHash, KeyScheduleInfo);
                try
                {
                    return new SecureFrameCodec(mobile.SessionId,
                        material.AsSpan(0, 32), material.AsSpan(32, 4),
                        material.AsSpan(36, 32), material.AsSpan(68, 4));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(material);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secret);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(parsed.SessionId);
            CryptographicOperations.ZeroMemory(parsed.MobileNonce);
            CryptographicOperations.ZeroMemory(parsed.AgentNonce);
            CryptographicOperations.ZeroMemory(parsed.MobileEphemeralSpki);
            CryptographicOperations.ZeroMemory(parsed.AgentEphemeralSpki);
            CryptographicOperations.ZeroMemory(parsed.Signature);
        }
    }

    public static byte[] CreateKeyConfirmation(SecureFrameCodec codec, byte role, ReadOnlySpan<byte> transcriptHash)
    {
        if (role is not (0x01 or 0x02) || transcriptHash.Length != 32)
            throw new ArgumentException("Invalid key confirmation data.");
        var payload = new byte[33];
        payload[0] = role;
        transcriptHash.CopyTo(payload.AsSpan(1));
        try
        {
            return codec.Encrypt(ConfirmationType, payload);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    public static void VerifyKeyConfirmation(SecureFrameCodec codec, ReadOnlySpan<byte> frame, byte expectedRole, ReadOnlySpan<byte> transcriptHash)
    {
        var decrypted = codec.Decrypt(frame);
        try
        {
            if (decrypted.Type != ConfirmationType || decrypted.Payload.Length != 33 ||
                decrypted.Payload[0] != expectedRole ||
                !CryptographicOperations.FixedTimeEquals(decrypted.Payload.AsSpan(1), transcriptHash))
                throw new CryptographicException("Encrypted key confirmation failed.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(decrypted.Payload);
        }
    }

    private static MobileHello ParseMobileHello(ReadOnlySpan<byte> data)
    {
        const int fixedPrefix = 1 + 1 + 8 + 36 + SessionIdBytes + NonceBytes + 2;
        if (data.Length < fixedPrefix + 1 + 2 + MinimumSignatureBytes)
            throw new InvalidDataException("Mobile hello is truncated.");
        var offset = 0;
        if (data[offset++] != MobileHelloType || data[offset++] != Version)
            throw new InvalidDataException("Unsupported mobile hello.");
        var accountId = BinaryPrimitives.ReadUInt64BigEndian(data.Slice(offset, 8));
        offset += 8;
        if (accountId == 0 || accountId > long.MaxValue)
            throw new InvalidDataException("Invalid account ID.");
        var deviceId = Encoding.ASCII.GetString(data.Slice(offset, 36));
        offset += 36;
        if (CanonicalDeviceId(deviceId) != deviceId)
            throw new InvalidDataException("Device ID is not a canonical UUID.");
        var sessionId = data.Slice(offset, SessionIdBytes).ToArray();
        offset += SessionIdBytes;
        var mobileNonce = data.Slice(offset, NonceBytes).ToArray();
        offset += NonceBytes;
        var spkiLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
        offset += 2;
        if (spkiLength is < 1 or > MaximumSpkiBytes || data.Length < offset + spkiLength + 2)
            throw new InvalidDataException("Invalid mobile ephemeral key length.");
        var spki = data.Slice(offset, spkiLength).ToArray();
        offset += spkiLength;
        var signaturePrefixLength = offset;
        var signatureLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
        offset += 2;
        ValidateSignatureLength(signatureLength);
        if (data.Length != offset + signatureLength)
            throw new InvalidDataException("Invalid mobile hello signature length or trailing bytes.");
        return new MobileHello(accountId, deviceId, sessionId, mobileNonce, spki,
            data.Slice(offset, signatureLength).ToArray(), signaturePrefixLength);
    }

    private static AgentResponse ParseAgentResponse(ReadOnlySpan<byte> data)
    {
        const int fixedPrefix = 1 + 1 + 8 + 36 + SessionIdBytes + NonceBytes * 2 + 2;
        if (data.Length < fixedPrefix + 1 + 2 + 1 + 2 + MinimumSignatureBytes)
            throw new InvalidDataException("Agent response is truncated.");
        var offset = 0;
        if (data[offset++] != AgentResponseType || data[offset++] != Version)
            throw new InvalidDataException("Unsupported agent response.");
        var accountId = BinaryPrimitives.ReadUInt64BigEndian(data.Slice(offset, 8));
        offset += 8;
        if (accountId == 0 || accountId > long.MaxValue)
            throw new InvalidDataException("Invalid account ID.");
        var deviceId = Encoding.ASCII.GetString(data.Slice(offset, 36));
        offset += 36;
        if (CanonicalDeviceId(deviceId) != deviceId)
            throw new InvalidDataException("Device ID is not a canonical UUID.");
        var sessionId = data.Slice(offset, SessionIdBytes).ToArray();
        offset += SessionIdBytes;
        var mobileNonce = data.Slice(offset, NonceBytes).ToArray();
        offset += NonceBytes;
        var agentNonce = data.Slice(offset, NonceBytes).ToArray();
        offset += NonceBytes;
        var mobileSpkiLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
        offset += 2;
        if (mobileSpkiLength is < 1 or > MaximumSpkiBytes || data.Length < offset + mobileSpkiLength + 2)
            throw new InvalidDataException("Invalid echoed mobile key length.");
        var mobileSpki = data.Slice(offset, mobileSpkiLength).ToArray();
        offset += mobileSpkiLength;
        var agentSpkiLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
        offset += 2;
        if (agentSpkiLength is < 1 or > MaximumSpkiBytes || data.Length < offset + agentSpkiLength + 2)
            throw new InvalidDataException("Invalid agent ephemeral key length.");
        var agentSpki = data.Slice(offset, agentSpkiLength).ToArray();
        offset += agentSpkiLength;
        var signaturePrefixLength = offset;
        var signatureLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
        offset += 2;
        ValidateSignatureLength(signatureLength);
        if (data.Length != offset + signatureLength)
            throw new InvalidDataException("Invalid agent response signature length or trailing bytes.");
        return new AgentResponse(accountId, deviceId, sessionId, mobileNonce, agentNonce,
            mobileSpki, agentSpki, data.Slice(offset, signatureLength).ToArray(), signaturePrefixLength);
    }

    private static string CanonicalDeviceId(string value)
    {
        if (!Guid.TryParseExact(value, "D", out var guid))
            throw new InvalidDataException("Invalid device UUID.");
        var canonical = guid.ToString("D");
        if (!string.Equals(value, canonical, StringComparison.Ordinal))
            throw new InvalidDataException("Device UUID must be lowercase canonical text.");
        return canonical;
    }

    private static bool IsP256(ECDiffieHellman key)
    {
        var parameters = key.ExportParameters(false);
        return key.KeySize == 256 && parameters.Curve.Oid.Value == "1.2.840.10045.3.1.7";
    }

    private static void ValidateSignatureLength(int length)
    {
        if (length is < MinimumSignatureBytes or > MaximumSignatureBytes)
            throw new InvalidDataException("Invalid DER signature length.");
    }

    private static byte[] UInt16Bytes(int value)
    {
        var result = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(result, checked((ushort)value));
        return result;
    }

    private static byte[] Join(params byte[][] arrays)
    {
        var length = arrays.Sum(array => array.Length);
        var result = new byte[length];
        var offset = 0;
        foreach (var array in arrays)
        {
            array.CopyTo(result, offset);
            offset += array.Length;
        }
        return result;
    }

    private sealed record MobileHello(
        ulong AccountId, string DeviceId, byte[] SessionId, byte[] MobileNonce,
        byte[] EphemeralSpki, byte[] Signature, int SignaturePrefixLength);

    private sealed record AgentResponse(
        ulong AccountId, string DeviceId, byte[] SessionId, byte[] MobileNonce,
        byte[] AgentNonce, byte[] MobileEphemeralSpki, byte[] AgentEphemeralSpki,
        byte[] Signature, int SignaturePrefixLength);
}
