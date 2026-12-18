using System.Buffers.Binary;
using System.Security.Cryptography;

namespace VeyonMobileAgent;

internal sealed record DecryptedFrame(byte Type, ulong Sequence, byte[] Payload);

internal sealed class SecureFrameCodec : IDisposable
{
    public const int MaximumRelayFrameBytes = 256 * 1024;
    public const int HeaderBytes = 26;
    public const int TagBytes = 16;
    public const int MaximumPlaintextBytes = MaximumRelayFrameBytes - HeaderBytes - TagBytes;

    private const byte ProtocolVersion = 1;
    private readonly byte[] _sessionId;
    private readonly byte[] _sendKey;
    private readonly byte[] _sendNoncePrefix;
    private readonly byte[] _receiveKey;
    private readonly byte[] _receiveNoncePrefix;
    private ulong _sendSequence;
    private ulong _receiveSequence;
    private bool _disposed;

    public SecureFrameCodec(ReadOnlySpan<byte> sessionId, ReadOnlySpan<byte> sendKey,
        ReadOnlySpan<byte> sendNoncePrefix, ReadOnlySpan<byte> receiveKey,
        ReadOnlySpan<byte> receiveNoncePrefix)
    {
        if (sessionId.Length != 16)
            throw new ArgumentException("Session ID must contain 16 bytes.", nameof(sessionId));
        if (sendKey.Length != 32 || receiveKey.Length != 32)
            throw new ArgumentException("AES-256 keys must contain 32 bytes.");
        if (sendNoncePrefix.Length != 4 || receiveNoncePrefix.Length != 4)
            throw new ArgumentException("Nonce prefixes must contain 4 bytes.");

        _sessionId = sessionId.ToArray();
        _sendKey = sendKey.ToArray();
        _sendNoncePrefix = sendNoncePrefix.ToArray();
        _receiveKey = receiveKey.ToArray();
        _receiveNoncePrefix = receiveNoncePrefix.ToArray();
    }

    public byte[] Encrypt(byte type, ReadOnlySpan<byte> plaintext)
    {
        ThrowIfDisposed();
        if (type == 0) throw new ArgumentOutOfRangeException(nameof(type));
        if (plaintext.Length > MaximumPlaintextBytes) throw new ArgumentOutOfRangeException(nameof(plaintext));
        if (_sendSequence == ulong.MaxValue)
            throw new CryptographicException("Sequence exhausted. Establish a new session.");

        var frame = new byte[HeaderBytes + plaintext.Length + TagBytes];
        frame[0] = ProtocolVersion;
        frame[1] = type;
        _sessionId.CopyTo(frame, 2);
        BinaryPrimitives.WriteUInt64BigEndian(frame.AsSpan(18, 8), _sendSequence);

        var nonce = BuildNonce(_sendNoncePrefix, _sendSequence);
        var associatedData = BuildAssociatedData(frame.AsSpan(0, HeaderBytes));
        try
        {
            var ciphertext = frame.AsSpan(HeaderBytes, plaintext.Length);
            var tag = frame.AsSpan(HeaderBytes + plaintext.Length, TagBytes);
            using var aes = new AesGcm(_sendKey, TagBytes);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
            _sendSequence++;
            return frame;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(associatedData);
        }
    }

    public DecryptedFrame Decrypt(ReadOnlySpan<byte> frame)
    {
        ThrowIfDisposed();
        if (frame.Length < HeaderBytes + TagBytes || frame.Length > MaximumRelayFrameBytes)
            throw new InvalidDataException("Invalid encrypted frame length.");
        if (frame[0] != ProtocolVersion || frame[1] == 0)
            throw new InvalidDataException("Unsupported encrypted frame header.");

        if (!CryptographicOperations.FixedTimeEquals(frame.Slice(2, 16), _sessionId))
            throw new CryptographicException("Encrypted frame belongs to another session.");

        var sequence = BinaryPrimitives.ReadUInt64BigEndian(frame.Slice(18, 8));
        if (sequence != _receiveSequence || _receiveSequence == ulong.MaxValue)
            throw new InvalidDataException("Unexpected or replayed encrypted frame sequence.");

        var plaintextLength = frame.Length - HeaderBytes - TagBytes;
        var plaintext = new byte[plaintextLength];
        var nonce = BuildNonce(_receiveNoncePrefix, sequence);
        var associatedData = BuildAssociatedData(frame[..HeaderBytes]);

        try
        {
            using var aes = new AesGcm(_receiveKey, TagBytes);
            aes.Decrypt(nonce, frame.Slice(HeaderBytes, plaintextLength),
                frame.Slice(HeaderBytes + plaintextLength, TagBytes), plaintext, associatedData);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(associatedData);
        }

        _receiveSequence++;
        return new DecryptedFrame(frame[1], sequence, plaintext);
    }

    private byte[] BuildAssociatedData(ReadOnlySpan<byte> header)
    {
        var associatedData = new byte[_sessionId.Length + header.Length];
        _sessionId.CopyTo(associatedData, 0);
        header.CopyTo(associatedData.AsSpan(_sessionId.Length));
        return associatedData;
    }

    private static byte[] BuildNonce(ReadOnlySpan<byte> prefix, ulong sequence)
    {
        var nonce = new byte[12];
        prefix.CopyTo(nonce);
        BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4, 8), sequence);
        return nonce;
    }

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    public void Dispose()
    {
        if (_disposed) return;
        CryptographicOperations.ZeroMemory(_sessionId);
        CryptographicOperations.ZeroMemory(_sendKey);
        CryptographicOperations.ZeroMemory(_sendNoncePrefix);
        CryptographicOperations.ZeroMemory(_receiveKey);
        CryptographicOperations.ZeroMemory(_receiveNoncePrefix);
        _disposed = true;
    }
}
