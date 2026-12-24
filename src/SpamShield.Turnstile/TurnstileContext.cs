using System.Security.Cryptography;

namespace SpamShield.Turnstile;

public static class TurnstileContext
{
    /// <summary>Generate an opaque nonce. Host must bind it to the authorized session and action, expire it,
    /// retain it on the server, and use the server-side value when validating the submitted token.</summary>
    public static string CreateNonce() => Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
}
