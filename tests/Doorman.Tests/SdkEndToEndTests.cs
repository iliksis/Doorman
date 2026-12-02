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

namespace Doorman.Tests;

/// <summary>The ASP.NET SDK against a real in-process Doorman over Kestrel: checks what the SDK's fake Doorman can lie about.</summary>
public sealed class SdkEndToEndTests : IAsyncLifetime
{
    private const string Password = "correct horse battery";
    private readonly DoormanFactory _f = new();
    private readonly InMemorySessionStore _store = new();
    private readonly string _clientId = $"app{Guid.NewGuid():N}";
    private string _userId = "";
    private string _appUrl = "";
    private WebApplication _app = null!;
    private HttpClient _browser = null!;
    private string _doormanUrl = "";

    public async ValueTask InitializeAsync()
    {
        _f.UseKestrel(0);
        _f.StartServer();
        _doormanUrl = _f.ClientOptions.BaseAddress.ToString().TrimEnd('/');
        var b = WebApplication.CreateBuilder();
        b.WebHost.UseSetting("urls", "http://127.0.0.1:0");
        b.Services.AddSingleton<TimeProvider>(_f.Time);
        b.Services.AddAuthorization();
        // Options bind lazily, so the redirect URI can use the port Kestrel picks below.
        b.Services.AddDoormanSdk(o =>
        {
            o.Issuer = _doormanUrl;
            o.ClientId = _clientId;
            o.ClientSecret = _secret;
            o.RedirectUri = _appUrl + "/auth/callback";
            o.SessionStore = _store;
            o.SecureCookies = false;
            o.OnUser = u => Task.FromResult(u.Sub);
        });
        b.Services.Configure<OpenIdConnectOptions>("Doorman", o => o.RequireHttpsMetadata = false); // the in-process Doorman is plain http
        _app = b.Build();
        _app.UseRouting();
        _app.UseDoormanSdk();
        _app.UseAuthorization();
        _app.MapDoormanSdk();
        await _app.StartAsync();
        // 'localhost' vs Doorman's 127.0.0.1: different cookie hosts, as in production.
        _appUrl = "http://localhost:" + new Uri(_app.Urls.First()).Port;

        using var scope = _f.Services.CreateScope();
        var grants = scope.ServiceProvider.GetRequiredService<GrantService>();
        _secret = (await grants.CreateAppAsync(_clientId, _clientId, [_appUrl + "/auth/callback"], true, "test"))!;
        foreach (var role in new[] { "EDITOR", "ADMIN" }) await grants.CreateRoleAsync(_clientId, role, "test");
        var users = scope.ServiceProvider.GetRequiredService<UserManager<Identity.DoormanUser>>();
        var user = new Identity.DoormanUser { UserName = _clientId, DisplayName = "Ada" };
        Assert.True((await users.CreateAsync(user, Password)).Succeeded);
        _userId = user.Id;
        await grants.SetGrantAsync(_userId, _clientId, "EDITOR", "test");

        _browser = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = true });
    }

    private string _secret = "";

    public async ValueTask DisposeAsync()
    {
        _browser?.Dispose();
        if (_app is not null) await _app.DisposeAsync();
        _f.Dispose();
    }

    private Uri Abs(HttpResponseMessage r) => new(r.RequestMessage!.RequestUri!, r.Headers.Location!);

    // Drives the browser through the App's login, Doorman's login page and back to the App.
    private async Task SignInAsync()
    {
        var r = await _browser.GetAsync($"{_appUrl}/auth/login?returnUrl=/board");
        var authorize = Abs(r);
        var q = HttpUtility.ParseQueryString(authorize.Query);
        Assert.StartsWith(_doormanUrl + "/connect/authorize", authorize.GetLeftPart(UriPartial.Path));
        Assert.Equal("S256", q["code_challenge_method"]);
        Assert.False(string.IsNullOrEmpty(q["code_challenge"]));
        Assert.Equal(_appUrl + "/auth/callback", q["redirect_uri"]);

        r = await _browser.GetAsync(authorize);
        var loginUrl = Abs(r);
        var page = await _browser.GetStringAsync(loginUrl);
        var token = Regex.Match(page, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        var returnUrl = HttpUtility.HtmlDecode(Regex.Match(page, "name=\"ReturnUrl\"[^>]*value=\"([^\"]*)\"").Groups[1].Value);
        r = await _browser.PostAsync(loginUrl, new FormUrlEncodedContent(new Dictionary<string, string>
            { ["Username"] = _clientId, ["Password"] = Password, ["ReturnUrl"] = returnUrl, ["__RequestVerificationToken"] = token }));
        r = await _browser.GetAsync(Abs(r));
        var callback = Abs(r);
        Assert.StartsWith(_appUrl + "/auth/callback", callback.ToString());

        r = await _browser.GetAsync(callback);
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        Assert.Equal("/board", r.Headers.Location!.OriginalString);
    }

    private async Task<string[]?> RolesAsync()
    {
        var r = await _browser.GetAsync($"{_appUrl}/auth/user");
        if (r.StatusCode == HttpStatusCode.Unauthorized) return null;
        r.EnsureSuccessStatusCode();
        var json = await r.Content.ReadFromJsonAsync<JsonElement>();
        return json.GetProperty("roles").EnumerateArray().Select(e => e.GetString()!).ToArray();
    }

    [Fact]
    public async Task Sign_in_refresh_and_sign_out_work_against_a_real_doorman()
    {
        await SignInAsync();
        Assert.Equal(["EDITOR"], await RolesAsync());
        Assert.Equal(1, _store.Count);

        using (var scope = _f.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<GrantService>().SetGrantAsync(_userId, _clientId, "ADMIN", "test");
        Assert.Equal(["EDITOR"], await RolesAsync()); // still fresh: no refresh yet
        _f.Time.Advance(OidcSetup.TokenLifetime + TimeSpan.FromSeconds(1));
        Assert.Equal(["ADMIN"], await RolesAsync());

        var req = new HttpRequestMessage(HttpMethod.Post, $"{_appUrl}/auth/logout");
        req.Headers.Add("X-Requested-With", "fetch");
        var logout = await _browser.SendAsync(req);
        var redirect = new Uri((await logout.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("redirect").GetString()!);
        Assert.Equal(_doormanUrl + "/connect/endsession", redirect.GetLeftPart(UriPartial.Path));
        Assert.False(string.IsNullOrEmpty(HttpUtility.ParseQueryString(redirect.Query)["id_token_hint"]));
        await _browser.GetAsync(redirect);

        Assert.Equal(0, _store.Count);
        using var verify = _f.Services.CreateScope();
        var db = verify.ServiceProvider.GetRequiredService<DoormanDbContext>();
        Assert.NotNull((await db.UserSessions.SingleAsync(s => s.UserId == _userId)).RevokedAt);
    }

    [Fact]
    public async Task Removing_the_grant_ends_the_app_session_on_the_next_refresh()
    {
        await SignInAsync();
        using (var scope = _f.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<GrantService>().RemoveGrantAsync(_userId, _clientId, "test");
        _f.Time.Advance(OidcSetup.TokenLifetime + TimeSpan.FromSeconds(1));

        Assert.Null(await RolesAsync());
        Assert.Equal(0, _store.Count);
    }
}
