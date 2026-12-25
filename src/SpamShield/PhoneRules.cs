using System;
using System.Text;
using System.Text.RegularExpressions;

namespace SpamShield;

internal enum PhoneStatus { Missing, Invalid, NonPersonalNanp, ValidFormat, UncertainFormat }

internal static class PhoneRules
{
    // Input is already bounded to 40 characters. Remove only a trailing numeric extension.
    private static readonly Regex Extension = new Regex(@"\s*(?:ext\.?|x|#)\s*[0-9]{1,8}$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static PhoneStatus Check(string? raw)
    {
        if (raw is null) return PhoneStatus.Missing;
        if (raw.Length > 40 || raw.IndexOfAny(new[] { '\r', '\n', '\0' }) >= 0) return PhoneStatus.Invalid;
        if (string.IsNullOrWhiteSpace(raw)) return PhoneStatus.Missing;
        var input = Extension.Replace(raw.Trim(), "");
        if (input.Length == 0) return PhoneStatus.Invalid;

        bool international = input[0] == '+' || input.StartsWith("00", StringComparison.Ordinal);
        int prefix = input[0] == '+' ? 1 : international ? 2 : 0;
        var digits = new StringBuilder(15);
        for (int i = prefix; i < input.Length; i++)
        {
            char c = input[i];
            if (c >= '0' && c <= '9') digits.Append(c);
            else if (c != ' ' && c != '-' && c != '(' && c != ')' && c != '.' && c != '/')
                return PhoneStatus.Invalid;
        }

        var number = digits.ToString();
        if (number.Length < 7 || number.Length > 15) return PhoneStatus.Invalid;
        if (international && number[0] == '0') return PhoneStatus.Invalid;
        if (international && number[0] != '1')
            return AllSame(number) ? PhoneStatus.UncertainFormat : PhoneStatus.ValidFormat;

        bool explicitNanp = international;
        if (number.Length == 11 && number[0] == '1') number = number.Substring(1);
        else if (explicitNanp) return PhoneStatus.Invalid;

        if (number.Length != 10 || number[0] < '2' || number[3] < '2')
            return explicitNanp ? PhoneStatus.Invalid : PhoneStatus.UncertainFormat;
        // Keep the existing explicit NANP 555 exchange policy, not an ownership claim.
        if (number.Substring(3, 3) == "555") return PhoneStatus.NonPersonalNanp;
        if (AllSame(number) || number.Substring(1, 2) == "11")
            return PhoneStatus.UncertainFormat;
        return PhoneStatus.ValidFormat;
    }

    private static bool AllSame(string number)
    {
        for (int i = 1; i < number.Length; i++)
            if (number[i] != number[0]) return false;
        return true;
    }
}
