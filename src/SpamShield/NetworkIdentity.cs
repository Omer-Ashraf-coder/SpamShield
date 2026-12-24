using System;
using System.Net;
using System.Net.Sockets;

namespace SpamShield;

/// <summary>Canonical network key for abuse budgets only, never an account or device identity.</summary>
public static class NetworkIdentity
{
    public static int ValidatePrefix(int prefixLength) =>
        prefixLength >= 32 && prefixLength <= 128 ? prefixLength : throw new ArgumentOutOfRangeException(nameof(prefixLength));

    public static IPAddress ForBudget(IPAddress ip, int ipv6PrefixLength = 64)
    {
        if (ip == null) throw new ArgumentNullException(nameof(ip));
        ValidatePrefix(ipv6PrefixLength);
        if (ip.IsIPv4MappedToIPv6) return ip.MapToIPv4();
        if (ip.AddressFamily != AddressFamily.InterNetworkV6) return ip;
        var bytes = ip.GetAddressBytes();
        int whole = ipv6PrefixLength / 8;
        int remainder = ipv6PrefixLength % 8;
        if (remainder != 0)
        {
            bytes[whole] &= (byte)(0xff << (8 - remainder));
            whole++;
        }
        Array.Clear(bytes, whole, bytes.Length - whole);
        return new IPAddress(bytes);
    }
}
