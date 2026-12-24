using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace SpamShield.SendGrid;

internal sealed class SendGridSignatureVerifier
{
    private readonly byte[][] _keys;

    public SendGridSignatureVerifier(IEnumerable<string> publicKeys)
    {
        if (publicKeys == null) throw new ArgumentNullException(nameof(publicKeys));
        var keys = publicKeys.Take(5).ToArray();
        if (keys.Length is < 1 or > 4)
            throw new ArgumentException("Configure one to four trusted signing keys.", nameof(publicKeys));
        _keys = keys.Select(ParseKey).ToArray();
    }

    private static byte[] ParseKey(string encoded)
    {
        if (string.IsNullOrEmpty(encoded) || encoded.Length > 512 || encoded.Any(char.IsWhiteSpace))
            throw new ArgumentException("Use a Base64-encoded ECDSA SubjectPublicKeyInfo public key.");
        try
        {
            var bytes = Convert.FromBase64String(encoded);
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(bytes, out int consumed);
            if (consumed != bytes.Length || key.KeySize is not (256 or 384 or 521))
                throw new ArgumentException("Invalid ECDSA public key.");
            return bytes;
        }
        catch (FormatException) { throw new ArgumentException("Invalid Base64 public key."); }
        catch (CryptographicException) { throw new ArgumentException("Invalid ECDSA public key."); }
    }

    public SendGridFeedbackDecision Verify(byte[] body, string? timestamp, string? signature,
        DateTimeOffset now, TimeSpan maxAge, TimeSpan futureSkew)
    {
        if (timestamp == null || timestamp.Length is < 1 or > 12 ||
            timestamp.Any(c => c < '0' || c > '9') ||
            !long.TryParse(timestamp, NumberStyles.None, CultureInfo.InvariantCulture, out long seconds) ||
            seconds <= 0 || signature == null || signature.Length is < 1 or > 256 || signature.Any(char.IsWhiteSpace))
            return SendGridFeedbackDecision.Unauthorized;

        var ageSeconds = now.ToUnixTimeSeconds() - seconds;
        if (ageSeconds > maxAge.TotalSeconds || ageSeconds < -futureSkew.TotalSeconds)
            return SendGridFeedbackDecision.TimestampOutsideWindow;

        byte[] signatureBytes;
        try { signatureBytes = Convert.FromBase64String(signature); }
        catch (FormatException) { return SendGridFeedbackDecision.Unauthorized; }

        // Verify the unmodified timestamp header followed by the exact original body bytes.
        var timestampBytes = Encoding.ASCII.GetBytes(timestamp);
        var data = new byte[timestampBytes.Length + body.Length];
        Buffer.BlockCopy(timestampBytes, 0, data, 0, timestampBytes.Length);
        Buffer.BlockCopy(body, 0, data, timestampBytes.Length, body.Length);

        foreach (var keyBytes in _keys)
        {
            try
            {
                using var key = ECDsa.Create();
                key.ImportSubjectPublicKeyInfo(keyBytes, out _);
                if (key.VerifyData(data, signatureBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
                    return SendGridFeedbackDecision.Accepted;
            }
            catch (CryptographicException) { }
        }
        return SendGridFeedbackDecision.Unauthorized;
    }
}
