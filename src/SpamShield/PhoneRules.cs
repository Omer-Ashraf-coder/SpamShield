using System;
using System.Text;

namespace SpamShield;

internal enum PhoneStatus { Missing, Invalid, NonPersonalNanp, ValidFormat }

internal static class PhoneRules
{
    public static PhoneStatus Check(string? raw)
    {
        if (raw is null) return PhoneStatus.Missing;
        if (raw.Length > 40 || raw.IndexOfAny(new[] { '\r', '\n', '\0' }) >= 0) return PhoneStatus.Invalid;
        if (string.IsNullOrWhiteSpace(raw)) return PhoneStatus.Missing;
        var input = raw.Trim();

        bool international = input[0] == '+';
        var digits = new StringBuilder(15);
        for (int i = international ? 1 : 0; i < input.Length; i++)
        {
            char c = input[i];
            if (c >= '0' && c <= '9') digits.Append(c);
            else if (c != ' ' && c != '-' && c != '(' && c != ')' && c != '.')
                return PhoneStatus.Invalid;
        }

        var number = digits.ToString();
        if (number.Length == 0) return PhoneStatus.Invalid;
        if (number.Length == 11 && number[0] == '1') number = number.Substring(1);
        else if (international && number[0] != '1')
        {
            // E.164-shaped international input only. No claim about reachability or assignment.
            return number.Length >= 7 && number.Length <= 15 && number[0] != '0'
                ? PhoneStatus.ValidFormat : PhoneStatus.Invalid;
        }
        else if (international) return PhoneStatus.Invalid;

        if (number.Length != 10 || number[0] < '2' || number[3] < '2')
            return PhoneStatus.Invalid;
        // 555 exchanges are not ordinary personal numbers (including remaining service numbers).
        if (number.Substring(3, 3) == "555") return PhoneStatus.NonPersonalNanp;
        return PhoneStatus.ValidFormat;
    }
}
