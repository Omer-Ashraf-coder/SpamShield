using System;
using System.Text;
using System.Globalization;
using System.Text.RegularExpressions;

namespace SpamShield;

internal enum PhoneStatus { Missing, Invalid, NonPersonalNanp, ValidFormat, Nanp555Exchange, PossibleNanp555Exchange, UnrecognizedNationalFormat, ImplausibleNumberPattern }

internal static class PhoneRules
{
    // Input is already bounded to 40 characters. Strip recognized presentation suffixes only.
    private static readonly Regex Extension = new Regex(@"\s*,?\s*(?:extension|ext\.?|x|#)\s*[0-9]{1,8}$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex Annotation = new Regex(@"\s*\((?:mobile|cell(?: phone)?|home|work|office|landline|fax)\)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static PhoneStatus Check(string? raw, bool assumeNanpForNational = false)
    {
        if (raw is null) return PhoneStatus.Missing;
        if (raw.Length > 40 || raw.IndexOfAny(new[] { '\r', '\n', '\0' }) >= 0) return PhoneStatus.Invalid;
        if (string.IsNullOrWhiteSpace(raw)) return PhoneStatus.Missing;
        // Normalize presentation characters only. Never normalize arbitrary letters or controls.
        var formatted = new StringBuilder(raw.Length);
        foreach (char c in raw)
        {
            if (char.IsControl(c)) return PhoneStatus.Invalid;
            var category = char.GetUnicodeCategory(c);
            formatted.Append(category == UnicodeCategory.SpaceSeparator ? ' ' :
                category == UnicodeCategory.DashPunctuation || c == '\u2212' ? '-' : c);
        }
        var input = formatted.ToString().Trim();
        // Accept one recognized label and one numeric extension, in either order.
        // A repeated label/extension is left in the base and fails syntax validation.
        if (Annotation.IsMatch(input))
            input = Extension.Replace(Annotation.Replace(input, "").TrimEnd(), "").TrimEnd();
        else
            input = Annotation.Replace(Extension.Replace(input, "").TrimEnd(), "").TrimEnd();
        // Common parenthesized international calling-code presentation: (+1), (+44).
        if (input.StartsWith("(+", StringComparison.Ordinal))
        {
            int close = input.IndexOf(')');
            if (close >= 3 && close <= 5 &&
                AllAsciiDigits(input.Substring(2, close - 2)))
                input = input.Substring(1, close - 1) + input.Substring(close + 1);
        }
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
            return AllSame(number) ? PhoneStatus.ImplausibleNumberPattern : PhoneStatus.ValidFormat;

        bool explicitNanp = international;
        if (number.Length == 11 && number[0] == '1') number = number.Substring(1);
        else if (explicitNanp) return PhoneStatus.Invalid;

        if (number.Length != 10 || number[0] < '2' || number[3] < '2')
            return explicitNanp ? PhoneStatus.Invalid :
                AllSame(number) ? PhoneStatus.ImplausibleNumberPattern : PhoneStatus.UnrecognizedNationalFormat;
        // NANPA reserves 555-0100 through 555-0199 for fictional use; other
        // 555 numbers are review signals. National formats may belong elsewhere.
        if (number.Substring(3, 3) == "555")
        {
            if (!explicitNanp && !assumeNanpForNational) return PhoneStatus.PossibleNanp555Exchange;
            return number.Substring(6, 2) == "01" ? PhoneStatus.NonPersonalNanp : PhoneStatus.Nanp555Exchange;
        }
        if (AllSame(number) || number.Substring(1, 2) == "11")
            return PhoneStatus.ImplausibleNumberPattern;
        return PhoneStatus.ValidFormat;
    }

    private static bool AllAsciiDigits(string number)
    {
        foreach (char c in number)
            if (c < '0' || c > '9') return false;
        return number.Length != 0;
    }

    private static bool AllSame(string number)
    {
        for (int i = 1; i < number.Length; i++)
            if (number[i] != number[0]) return false;
        return true;
    }
}
