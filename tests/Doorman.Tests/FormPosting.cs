using System.Text.RegularExpressions;
using System.Web;

namespace Doorman.Tests;

/// <summary>Posting Doorman's Razor forms the way a browser does: with the antiforgery token from a form page.</summary>
public static partial class FormPosting
{
    /// <summary>The antiforgery token of the form on <paramref name="page"/>. Any form page works for any form: the token isn't page-specific.</summary>
    public static async Task<string> AntiforgeryTokenAsync(this HttpClient c, string page) =>
        TokenPattern().Match(await c.GetStringAsync(page)).Groups[1].Value;

    /// <summary>Posts <paramref name="form"/> to <paramref name="url"/> with the token from <paramref name="formPage"/> (default: <paramref name="url"/>).</summary>
    public static async Task<HttpResponseMessage> PostFormAsync(this HttpClient c, string url, Dictionary<string, string> form, string? formPage = null)
    {
        form["__RequestVerificationToken"] = await c.AntiforgeryTokenAsync(formPage ?? url);
        return await c.PostAsync(url, new FormUrlEncodedContent(form));
    }

    /// <summary>Submits the login form; a redirect means signed in.</summary>
    public static Task<HttpResponseMessage> LoginAsync(this HttpClient c, string username, string password = DoormanFactory.Password) =>
        c.PostFormAsync("/login", new() { ["Username"] = username, ["Password"] = password });

    /// <summary>Submits the login page an authorize request redirected to, keeping its ReturnUrl; a redirect back to authorize means signed in.</summary>
    public static async Task<HttpResponseMessage> LoginAtAsync(this HttpClient c, string loginUrl, string username, string password = DoormanFactory.Password)
    {
        var page = await c.GetStringAsync(loginUrl);
        return await c.PostAsync(loginUrl, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["Username"] = username, ["Password"] = password,
            ["ReturnUrl"] = HttpUtility.HtmlDecode(ReturnUrlPattern().Match(page).Groups[1].Value),
            ["__RequestVerificationToken"] = TokenPattern().Match(page).Groups[1].Value,
        }));
    }

    [GeneratedRegex("name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"")]
    private static partial Regex TokenPattern();

    [GeneratedRegex("name=\"ReturnUrl\"[^>]*value=\"([^\"]*)\"")]
    private static partial Regex ReturnUrlPattern();
}
