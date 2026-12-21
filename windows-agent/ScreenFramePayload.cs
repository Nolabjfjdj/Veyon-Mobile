using System.Buffers.Binary;

namespace VeyonMobileAgent;

internal sealed record ScreenFramePayload(ushort Width, ushort Height, byte[] Jpeg)
{
    public const int HeaderBytes = 4;
    public const int MaximumPixels = 16_777_216;
    public const int MaximumJpegBytes = SecureFrameCodec.MaximumPlaintextBytes - HeaderBytes;

    public static byte[] Encode(int width, int height, ReadOnlySpan<byte> jpeg)
    {
        ValidateDimensions(width, height);
        ValidateJpeg(jpeg);

        var payload = new byte[HeaderBytes + jpeg.Length];
        BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(0, 2), checked((ushort)width));
        BinaryPrimitives.WriteUInt16BigEndian(payload.AsSpan(2, 2), checked((ushort)height));
        jpeg.CopyTo(payload.AsSpan(HeaderBytes));
        return payload;
    }

    public static ScreenFramePayload Parse(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < HeaderBytes + 4 ||
            payload.Length > SecureFrameCodec.MaximumPlaintextBytes)
            throw new InvalidDataException("Invalid screen frame payload size.");

        var width = BinaryPrimitives.ReadUInt16BigEndian(payload[..2]);
        var height = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(2, 2));
        ValidateDimensions(width, height);
        var jpeg = payload[HeaderBytes..];
        ValidateJpeg(jpeg);
        return new ScreenFramePayload(width, height, jpeg.ToArray());
    }

    private static void ValidateDimensions(int width, int height)
    {
        if (width is < 1 or > 8192 || height is < 1 or > 8192 ||
            (long)width * height > MaximumPixels)
            throw new InvalidDataException("Invalid screen frame dimensions.");
    }

    private static void ValidateJpeg(ReadOnlySpan<byte> jpeg)
    {
        if (jpeg.Length < 4 || jpeg.Length > MaximumJpegBytes ||
            jpeg[0] != 0xff || jpeg[1] != 0xd8 ||
            jpeg[^2] != 0xff || jpeg[^1] != 0xd9)
            throw new InvalidDataException("Invalid JPEG screen frame.");
    }
}
