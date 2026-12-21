using System.Buffers.Binary;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;

namespace VeyonMobileAgent;

internal static class DesktopCaptureHost
{
    private const int MaximumWidth = 1280;
    private const int MaximumHeight = 720;
    private const int FrameIntervalMilliseconds = 200;

    public static async Task<int> RunAsync(CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("La capture du bureau nécessite Windows.");

        using var output = Console.OpenStandardOutput();
        while (!cancellationToken.IsCancellationRequested)
        {
            var frame = CaptureFrame();
            var length = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)frame.Length));
            await output.WriteAsync(length, cancellationToken);
            await output.WriteAsync(frame, cancellationToken);
            await output.FlushAsync(cancellationToken);
            await Task.Delay(FrameIntervalMilliseconds, cancellationToken);
        }

        return 0;
    }

    private static byte[] CaptureFrame()
    {
        var bounds = System.Windows.Forms.SystemInformation.VirtualScreen;
        if (bounds.Width < 1 || bounds.Height < 1)
            throw new InvalidOperationException("Aucun bureau interactif n'est disponible.");

        using var source = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format24bppRgb);
        using (var graphics = Graphics.FromImage(source))
            graphics.CopyFromScreen(bounds.Left, bounds.Top, 0, 0, source.Size, CopyPixelOperation.SourceCopy);

        var scale = Math.Min(1.0, Math.Min(
            (double)MaximumWidth / source.Width,
            (double)MaximumHeight / source.Height));

        for (var attempt = 0; attempt < 5; attempt++)
        {
            var width = Math.Max(1, (int)Math.Round(source.Width * scale));
            var height = Math.Max(1, (int)Math.Round(source.Height * scale));
            using var resized = new Bitmap(width, height, PixelFormat.Format24bppRgb);
            using (var graphics = Graphics.FromImage(resized))
            {
                graphics.CompositingQuality = System.Drawing.Drawing2D.CompositingQuality.HighSpeed;
                graphics.InterpolationMode = System.Drawing.Drawing2D.InterpolationMode.Bilinear;
                graphics.DrawImage(source, 0, 0, width, height);
            }

            var jpeg = EncodeJpeg(resized, 45L - attempt * 5L);
            try
            {
                return ScreenFramePayload.Encode(checked((ushort)width), checked((ushort)height), jpeg);
            }
            catch (InvalidDataException) when (attempt < 4)
            {
                scale *= 0.75;
            }
        }

        throw new InvalidDataException("La capture dépasse la taille maximale autorisée.");
    }

    private static byte[] EncodeJpeg(Bitmap bitmap, long quality)
    {
        var encoder = ImageCodecInfo.GetImageEncoders()
            .FirstOrDefault(candidate => candidate.FormatID == ImageFormat.Jpeg.Guid)
            ?? throw new InvalidOperationException("Encodeur JPEG indisponible.");
        using var parameters = new EncoderParameters(1);
        parameters.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, quality);
        using var stream = new MemoryStream();
        bitmap.Save(stream, encoder, parameters);
        return stream.ToArray();
    }
}
