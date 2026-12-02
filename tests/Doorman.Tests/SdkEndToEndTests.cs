using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Web;
using Doorman.Data;
using Doorman.Identity;
using Doorman.Sdk.AspNetCore;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;

namespace Doorman.Tests;

/// <summary>
/// The App SDK conformance suite: each scenario of the App integration contract runs against a real in-process Doorman over Kestrel,
/// once per SDK (ASP.NET in-process, JS core in a Node process). Checks what the SDKs' fake Doormans can lie about.
/// </summary>
public sealed class SdkEndToEndTests : IAsyncLifetime
{
    private const string Password = "correct horse battery";
    private readonly DoormanFactory _f = new();
    private readonly string _clientId = $"app{Guid.NewGuid():N}";
    private string _userId = "";
    private string _doormanUrl = "";
    private ISdkApp _app = null!;
    private HttpClient _browser = null!;

    public async ValueTask InitializeAsync()
    {
        _f.UseKestrel(0);
        _f.StartServer();
        _doormanUrl = _f.ClientOptions.BaseAddress.ToString().TrimEnd('/');
        using var scope = _f.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<Identity.DoormanUser>>();
        var user = new Identity.DoormanUser { UserName = _clientId, DisplayName = "Ada" };
        Assert.True((await users.CreateAsync(user, Password)).Succeeded);
        _userId = user.Id;
        _browser = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = true });
    }

    public async ValueTask DisposeAsync()
    {
        _browser?.Dispose();
        if (_app is not null) await _app.DisposeAsync();
        _f.Dispose();
    }

    /// <summary>Starts the App on <paramref name="sdk"/>, registers it in Doorman and gives the user the EDITOR Role.</summary>
    private async Task StartAppAsync(string sdk)
    {
        _app = sdk == "dotnet" ? await DotnetApp.StartAsync(_f.Time) : await JsApp.StartAsync();
        var redirect = _app.Url + "/auth/callback";
        using var scope = _f.Services.CreateScope();
        var grants = scope.ServiceProvider.GetRequiredService<GrantService>();
        var secret = (await grants.CreateAppAsync(_clientId, _clientId, [redirect], true, "test"))!;
        foreach (var role in new[] { "EDITOR", "ADMIN" }) await grants.CreateRoleAsync(_clientId, role, "test");
        await grants.SetGrantAsync(_userId, _clientId, "EDITOR", "test");
        await _app.ConfigureAsync(_doormanUrl, _clientId, secret, redirect);
        await _app.SyncClockAsync(_f.Time.GetUtcNow());
    }

    private static Uri Abs(HttpResponseMessage r) => new(r.RequestMessage!.RequestUri!, r.Headers.Location!);

    // Drives the browser through the App's login, Doorman's login page and back to the App.
    private async Task SignInAsync()
    {
        var r = await _browser.GetAsync($"{_app.Url}/auth/login?{_app.ReturnParam}=/board");
        var authorize = Abs(r);
        var q = HttpUtility.ParseQueryString(authorize.Query);
        Assert.StartsWith(_doormanUrl + "/connect/authorize", authorize.GetLeftPart(UriPartial.Path));
        Assert.Equal("S256", q["code_challenge_method"]);
        Assert.False(string.IsNullOrEmpty(q["code_challenge"]));
        Assert.Equal(_app.Url + "/auth/callback", q["redirect_uri"]);

        r = await _browser.GetAsync(authorize);
        var loginUrl = Abs(r);
        var page = await _browser.GetStringAsync(loginUrl);
        var token = Regex.Match(page, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        var returnUrl = HttpUtility.HtmlDecode(Regex.Match(page, "name=\"ReturnUrl\"[^>]*value=\"([^\"]*)\"").Groups[1].Value);
        r = await _browser.PostAsync(loginUrl, new FormUrlEncodedContent(new Dictionary<string, string>
            { ["Username"] = _clientId, ["Password"] = Password, ["ReturnUrl"] = returnUrl, ["__RequestVerificationToken"] = token }));
        r = await _browser.GetAsync(Abs(r));
        var callback = Abs(r);
        Assert.StartsWith(_app.Url + "/auth/callback", callback.ToString());

        r = await _browser.GetAsync(callback);
        Assert.True(r.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.SeeOther, $"callback answered {r.StatusCode}");
        Assert.Equal("/board", r.Headers.Location!.OriginalString);
    }

    private async Task<string[]?> RolesAsync()
    {
        var r = await _browser.GetAsync($"{_app.Url}/auth/user");
        if (r.StatusCode == HttpStatusCode.Unauthorized) return null;
        r.EnsureSuccessStatusCode();
        var json = await r.Content.ReadFromJsonAsync<JsonElement>();
        return json.GetProperty("roles").EnumerateArray().Select(e => e.GetString()!).ToArray();
    }

    /// <summary>Past the access token's lifetime, so the next request refreshes.</summary>
    private async Task ExpireAccessTokenAsync()
    {
        _f.Time.Advance(OidcSetup.TokenLifetime + TimeSpan.FromSeconds(1));
        await _app.SyncClockAsync(_f.Time.GetUtcNow());
    }

    private async Task<T> Doorman<T>(Func<IServiceProvider, Task<T>> f)
    {
        using var scope = _f.Services.CreateScope();
        return await f(scope.ServiceProvider);
    }

    private Task Doorman(Func<IServiceProvider, Task> f) => Doorman(async s => { await f(s); return 0; });

    [Theory, InlineData("dotnet"), InlineData("js")]
    public async Task Sign_in_gives_the_App_the_users_Role(string sdk)
    {
        await StartAppAsync(sdk);
        await SignInAsync();
        Assert.Equal(["EDITOR"], await RolesAsync());
        Assert.Equal(1, await _app.SessionCountAsync());
    }

    [Theory, InlineData("dotnet"), InlineData("js")]
    public async Task Refresh_shows_a_changed_Role(string sdk)
    {
        await StartAppAsync(sdk);
        await SignInAsync();
        await Doorman(s => s.GetRequiredService<GrantService>().SetGrantAsync(_userId, _clientId, "ADMIN", "test"));
        Assert.Equal(["EDITOR"], await RolesAsync()); // still fresh: no refresh yet
        await ExpireAccessTokenAsync();
        Assert.Equal(["ADMIN"], await RolesAsync());
    }

    [Theory, InlineData("dotnet"), InlineData("js")]
    public async Task Revoked_Session_ends_the_App_session_on_the_next_refresh(string sdk)
    {
        await StartAppAsync(sdk);
        await SignInAsync();
        await Doorman(s => s.GetRequiredService<SessionService>().RevokeAllAsync(_userId, SessionEndReason.RevokedByAdmin, "admin", null, null));
        await ExpireAccessTokenAsync();
        Assert.Null(await RolesAsync());
        Assert.Equal(0, await _app.SessionCountAsync());
    }

    [Theory, InlineData("dotnet"), InlineData("js")]
    public async Task Removed_Grant_ends_the_App_session_on_the_next_refresh(string sdk)
    {
        await StartAppAsync(sdk);
        await SignInAsync();
        await Doorman(s => s.GetRequiredService<GrantService>().RemoveGrantAsync(_userId, _clientId, "test"));
        await ExpireAccessTokenAsync();
        Assert.Null(await RolesAsync());
        Assert.Equal(0, await _app.SessionCountAsync());
    }

    [Theory, InlineData("dotnet"), InlineData("js")]
    public async Task Sign_out_ends_the_App_session_and_the_Doorman_Session(string sdk)
    {
        await StartAppAsync(sdk);
        await SignInAsync();
        var redirect = await _app.LogoutAsync(_browser);
        Assert.Equal(_doormanUrl + "/connect/endsession", redirect.GetLeftPart(UriPartial.Path));
        Assert.False(string.IsNullOrEmpty(HttpUtility.ParseQueryString(redirect.Query)["id_token_hint"]));
        await _browser.GetAsync(redirect);

        Assert.Equal(0, await _app.SessionCountAsync());
        Assert.Null(await RolesAsync());
        var session = await Doorman(s => s.GetRequiredService<DoormanDbContext>().UserSessions.SingleAsync(x => x.UserId == _userId));
        Assert.NotNull(session.RevokedAt);
    }
}

/// <summary>Driver for one App built on an SDK: the differences between the SDKs' route conventions live here, not in the scenarios.</summary>
internal interface ISdkApp : IAsyncDisposable
{
    /// <summary>Origin as the browser sees it: 'localhost', vs Doorman's 127.0.0.1, so the cookie hosts differ as in production.</summary>
    string Url { get; }
    /// <summary>Query parameter of the login route that carries the return path.</summary>
    string ReturnParam { get; }
    Task ConfigureAsync(string issuer, string clientId, string clientSecret, string redirectUri);
    Task SyncClockAsync(DateTimeOffset now);
    Task<int> SessionCountAsync();
    /// <summary>Signs out of the App and returns where the browser goes next.</summary>
    Task<Uri> LogoutAsync(HttpClient browser);
}

internal sealed class DotnetApp : ISdkApp
{
    private readonly InMemorySessionStore _store = new();
    private WebApplication _app = null!;
    private string _issuer = "", _clientId = "", _secret = "", _redirect = "";
    public string Url { get; private set; } = "";
    public string ReturnParam => "returnUrl";

    public static async Task<DotnetApp> StartAsync(FakeTimeProvider time)
    {
        var d = new DotnetApp();
        var b = WebApplication.CreateBuilder();
        b.WebHost.UseSetting("urls", "http://127.0.0.1:0");
        b.Services.AddSingleton<TimeProvider>(time);
        b.Services.AddAuthorization();
        // Options bind lazily, so they see the values ConfigureAsync sets after the App has started.
        b.Services.AddDoormanSdk(o =>
        {
            o.Issuer = d._issuer;
            o.ClientId = d._clientId;
            o.ClientSecret = d._secret;
            o.RedirectUri = d._redirect;
            o.SessionStore = d._store;
            o.SecureCookies = false;
            o.OnUser = u => Task.FromResult(u.Sub);
        });
        b.Services.Configure<OpenIdConnectOptions>("Doorman", o => o.RequireHttpsMetadata = false); // the in-process Doorman is plain http
        d._app = b.Build();
        d._app.UseRouting();
        d._app.UseDoormanSdk();
        d._app.UseAuthorization();
        d._app.MapDoormanSdk();
        await d._app.StartAsync();
        d.Url = "http://localhost:" + new Uri(d._app.Urls.First()).Port;
        return d;
    }

    public Task ConfigureAsync(string issuer, string clientId, string clientSecret, string redirectUri)
    {
        (_issuer, _clientId, _secret, _redirect) = (issuer, clientId, clientSecret, redirectUri);
        return Task.CompletedTask;
    }

    public Task SyncClockAsync(DateTimeOffset now) => Task.CompletedTask; // shares Doorman's TimeProvider
    public Task<int> SessionCountAsync() => Task.FromResult(_store.Count);

    public async Task<Uri> LogoutAsync(HttpClient browser)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, $"{Url}/auth/logout");
        req.Headers.Add("X-Requested-With", "fetch"); // the SDK's CSRF rule; it answers JSON instead of a redirect
        var r = await browser.SendAsync(req);
        return new Uri((await r.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("redirect").GetString()!);
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();
}

/// <summary>Runs sdk-js-app/app.mjs on the built JS core. Skips (fails under CI) when Node or the build is missing.</summary>
internal sealed class JsApp : ISdkApp
{
    private readonly HttpClient _http = new();
    private Process _node = null!;
    public string Url { get; private set; } = "";
    public string ReturnParam => "returnTo";

    public static async Task<JsApp> StartAsync()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "Doorman.slnx"))) root = root.Parent;
        if (root is null) Unavailable("repository root not found");
        if (!File.Exists(Path.Combine(root!.FullName, "packages", "js", "core", "dist", "index.js")))
            Unavailable("JS core is not built: run `npm ci && npm run build` in packages/js");

        var d = new JsApp();
        var stderr = new System.Text.StringBuilder();
        try
        {
            d._node = Process.Start(new ProcessStartInfo("node", Path.Combine(root.FullName, "tests", "Doorman.Tests", "sdk-js-app", "app.mjs"))
                { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false })!;
        }
        catch (System.ComponentModel.Win32Exception) { Unavailable("node is not on PATH"); }
        d._node.ErrorDataReceived += (_, e) => { lock (stderr) stderr.AppendLine(e.Data); };
        d._node.BeginErrorReadLine();
        var line = await d._node.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(15));
        if (line?.StartsWith("listening ") != true) throw new InvalidOperationException($"JS App did not start: {line}\n{stderr}");
        d.Url = "http://localhost:" + line["listening ".Length..];
        return d;
    }

    private static void Unavailable(string reason)
    {
        if (Environment.GetEnvironmentVariable("CI") == "true") Assert.Fail(reason);
        Assert.Skip(reason);
    }

    public async Task ConfigureAsync(string issuer, string clientId, string clientSecret, string redirectUri) =>
        (await _http.PostAsJsonAsync($"{Url}/__test/config", new { issuer, clientId, clientSecret, redirectUri })).EnsureSuccessStatusCode();

    public async Task SyncClockAsync(DateTimeOffset now) =>
        (await _http.PostAsJsonAsync($"{Url}/__test/now", new { ms = now.ToUnixTimeMilliseconds() })).EnsureSuccessStatusCode();

    public async Task<int> SessionCountAsync() =>
        (await _http.GetFromJsonAsync<JsonElement>($"{Url}/__test/store")).GetProperty("count").GetInt32();

    public async Task<Uri> LogoutAsync(HttpClient browser)
    {
        var r = await browser.PostAsync($"{Url}/auth/logout", null);
        Assert.Equal(HttpStatusCode.SeeOther, r.StatusCode);
        return new Uri(r.RequestMessage!.RequestUri!, r.Headers.Location!);
    }

    public ValueTask DisposeAsync()
    {
        _http.Dispose();
        if (_node is { HasExited: false }) _node.Kill(entireProcessTree: true);
        _node?.Dispose();
        return ValueTask.CompletedTask;
    }
}
