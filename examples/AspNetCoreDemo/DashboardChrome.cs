using System.Text;
using System.Text.Encodings.Web;

namespace SpamShield.Dashboard;

// Shared page width, branding and navigation for the reference dashboard and settings.
internal static class DashboardChrome
{
    internal const string Css = @"
.top{min-height:60px;background:var(--accent);color:#fff;display:flex;align-items:center;justify-content:space-between;padding:0 max(24px,calc((100% - 1500px)/2 + 24px));gap:12px;flex-wrap:wrap}
.brand{font-weight:700;font-size:20px;display:flex;align-items:center;gap:10px;white-space:nowrap}
.brand-icon{border:1px solid #b1c9e4;border-radius:7px;padding:1px 8px;background:#ffffff14}
.header-actions{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.top .nav-button{display:inline-flex;align-items:center;gap:7px;white-space:nowrap;color:#fff;font-weight:600;text-decoration:none;border:1px solid #ffffff80;border-radius:6px;padding:7px 11px;background:#ffffff16}
.top a.nav-button:hover{background:#ffffff30}.top .nav-button[aria-current=page]{background:#ffffff30;border-color:transparent}
.nav-icon{font-size:18px;line-height:1}
main{max-width:1500px;margin:auto;padding:25px 24px 45px}
@media(max-width:600px){main{padding:16px 12px}.top{padding:10px 12px}.header-actions{gap:8px}}
";

    internal static string Theme(string value) => value is "dark" or "light" ? value : "auto";

    // Navigation is supplied by the host, never a user-provided return URL.
    internal static bool IsLocalPath(string? path) => !string.IsNullOrEmpty(path) && path[0] == '/' &&
        !path.StartsWith("//", StringComparison.Ordinal) &&
        !path.Any(c => char.IsControl(c) || c is '\\' or '?' or '#' or '{' or '}' or '%');

    internal static string WithTheme(string path, string theme) =>
        path + (Theme(theme) == "auto" ? "" : "?theme=" + Theme(theme));

    internal static void StartHeader(StringBuilder html) =>
        html.Append("<header class=\"top\"><div class=\"brand\"><span class=\"brand-icon\" aria-hidden=\"true\">S</span>SpamShield</div><div class=\"header-actions\">");

    internal static void SettingsLink(StringBuilder html, string? path, string theme)
    {
        if (IsLocalPath(path))
            html.Append("<a class=\"nav-button\" href=\"").Append(HtmlEncoder.Default.Encode(WithTheme(path!, theme)))
                .Append("\"><span class=\"nav-icon\" aria-hidden=\"true\">&#9881;&#65038;</span>Settings</a>");
    }

    internal static void OperationsLink(StringBuilder html, string? path, string theme)
    {
        if (IsLocalPath(path))
            html.Append("<a class=\"nav-button\" href=\"").Append(HtmlEncoder.Default.Encode(WithTheme(path!, theme)))
                .Append("\"><span class=\"nav-icon\" aria-hidden=\"true\">&#128295;&#65038;</span>Operations</a>");
    }

    internal static void OperationsHeader(StringBuilder html, string? registrationPath, string theme)
    {
        StartHeader(html);
        if (IsLocalPath(registrationPath))
            html.Append("<a class=\"nav-button\" href=\"").Append(HtmlEncoder.Default.Encode(WithTheme(registrationPath!, theme)))
                .Append("\"><span class=\"nav-icon\" aria-hidden=\"true\">&#8592;</span>Registration activity</a>");
        html.Append("<span class=\"nav-button\" aria-current=\"page\"><span class=\"nav-icon\" aria-hidden=\"true\">&#128295;&#65038;</span>Operations</span></div></header>");
    }

    internal static void SettingsHeader(StringBuilder html, string? registrationPath, string theme)
    {
        StartHeader(html);
        if (IsLocalPath(registrationPath))
            html.Append("<a class=\"nav-button\" href=\"").Append(HtmlEncoder.Default.Encode(WithTheme(registrationPath!, theme)))
                .Append("\"><span class=\"nav-icon\" aria-hidden=\"true\">&#8592;</span>Registration activity</a>");
        html.Append("<span class=\"nav-button\" aria-current=\"page\"><span class=\"nav-icon\" aria-hidden=\"true\">&#9881;&#65038;</span>Settings</span></div></header>");
    }
}
