using System.Globalization;
using System.Text;
using Gatekeep.Modules.Protocol.Contracts;
using QRCoder;

namespace Gatekeep.Modules.Protocol.Core;

/// <summary>
/// The one reviewed QR encoder (Story 6.5b, review R-8): QRCoder, on the server, so Hosted Login's bundle takes no QR library.
/// An authenticator app's <c>otpauth</c> URI is encoded at medium error correction with a 4-module quiet zone, and rendered as
/// one SVG path: each run of dark modules in a row is a rectangle, so the client draws it with a single <c>path</c> on
/// <c>#fff</c>. The URI holds the seed, so the result only ever reaches the reveal response.
/// </summary>
internal static class TotpSetupQrRenderer
{
    /// <summary>The quiet zone, in modules, on every side: 4, as ISO/IEC 18004 asks.</summary>
    public const int QuietZone = 4;

    /// <summary><paramref name="uri"/>'s QR: its <c>viewBox</c> side in modules, the quiet zone included, and its path.</summary>
    public static TotpSetupQr Render(string uri)
    {
        ArgumentException.ThrowIfNullOrEmpty(uri);

        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(uri, QRCodeGenerator.ECCLevel.M);

        // A version-v symbol is 17 + 4v modules wide. QRCoder's matrix may already hold a light border around it; whatever it
        // holds, the symbol is placed inside exactly QuietZone light modules on every side.
        var matrix = data.ModuleMatrix;
        var modules = 17 + (4 * data.Version);
        var border = (matrix.Count - modules) / 2;
        var offset = QuietZone - border;
        var path = new StringBuilder();
        for (var y = border; y < border + modules; y++)
        {
            var row = matrix[y];
            var x = border;
            while (x < border + modules)
            {
                if (!row[x])
                {
                    x++;
                    continue;
                }

                var start = x;
                while (x < border + modules && row[x])
                {
                    x++;
                }

                path.Append(CultureInfo.InvariantCulture, $"M{start + offset} {y + offset}h{x - start}v1h-{x - start}z");
            }
        }

        return new TotpSetupQr(modules + (2 * QuietZone), path.ToString());
    }
}
