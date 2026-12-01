using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Web;
using Doorman.Sdk.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Doorman.Sdk.AspNetCore.Tests;

/// <summary>Stands in for Doorman: discovery, JWKS and a token endpoint that signs an ID token for the last nonce seen.</summary>
sealed class FakeDoorman(FakeTimeProvider time) : HttpMessageHandler
{
    const string Issuer = "https://doorman.test";
    readonly RsaSecurityKey _key = new(RSA.Create(2048)) { KeyId = "k1" };
    public string Nonce = "";
    public List<string> TokenRequests = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
    {
        var path = req.RequestUri!.AbsolutePath;
        if (path.EndsWith("openid-configuration"))
            return Json(new
            {
                issuer = Issuer,
                authorization_endpoint = Issuer + "/connect/authorize",
                token_endpoint = Issuer + "/connect/token",
                jwks_uri = Issuer + "/jwks",
                end_session_endpoint = Issuer + "/connect/endsession",
            });
        if (path == "/jwks")
            return new(HttpStatusCode.OK) { Content = new StringContent(
                JsonSerializer.Serialize(new { keys = new[] { JsonWebKeyConverter.ConvertFromRSASecurityKey(_key) } }), System.Text.Encoding.UTF8, "application/json") };
        if (path == "/connect/token")
        {
            TokenRequests.Add(await req.Content!.ReadAsStringAsync(ct));
            var now = time.GetUtcNow().UtcDateTime;
            var idToken = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = Issuer, Audience = "workboard", IssuedAt = now, NotBefore = now, Expires = now.AddMinutes(5),
                Claims = new Dictionary<string, object> { ["sub"] = "u1", ["name"] = "Ada", ["roles"] = new[] { "admin" }, ["nonce"] = Nonce },
                SigningCredentials = new SigningCredentials(_key, SecurityAlgorithms.RsaSha256),
            });
            return Json(new { access_token = "at-secret", refresh_token = "rt-secret", id_token = idToken, token_type = "Bearer", expires_in = 300 });
        }
        return new(HttpStatusCode.NotFound);
    }

    static HttpResponseMessage Json(object o) =>
        new(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(o), System.Text.Encoding.UTF8, "application/json") };
}

public class SignInTests : IAsyncLifetime
{
    readonly FakeTimeProvider _time = new(DateTimeOffset.UtcNow);
    readonly InMemorySessionStore _store = new();
    readonly FakeDoorman _doorman;
    readonly List<DoormanUser> _hookCalls = [];
    readonly Dictionary<string, string> _jar = [];
    bool _hookThrows;
    WebApplication _app = null!;
    HttpClient _client = null!;

    public SignInTests() => _doorman = new(_time);

    public async ValueTask InitializeAsync()
    {
        var b = WebApplication.CreateBuilder();
        b.WebHost.UseTestServer();
        b.Services.AddSingleton<TimeProvider>(_time);
        b.Services.AddAuthorization();
        b.Services.AddDoormanSdk(o =>
        {
            o.Issuer = "https://doorman.test";
            o.ClientId = "workboard";
            o.ClientSecret = "s3cret";
            o.RedirectUri = "http://localhost/auth/callback";
            o.SessionStore = _store;
            o.SecureCookies = false; // TestServer is plain http
            o.OnUser = u => { if (_hookThrows) throw new InvalidOperationException("db down"); _hookCalls.Add(u); return Task.FromResult("local-7"); };
        });
        b.Services.AddHttpClient("doorman-sdk").ConfigurePrimaryHttpMessageHandler(() => _doorman);
        _app = b.Build();
        _app.UseRouting();
        _app.UseDoormanSdk();
        _app.UseAuthorization();
        _app.MapDoormanSdk();
        _app.MapGet("/api/me", (HttpContext c) => c.User.FindFirst(DoormanSdkExtensions.LocalIdClaim)!.Value).RequireAuthorization();
        await _app.StartAsync();
        _client = _app.GetTestClient();
    }

    public async ValueTask DisposeAsync() => await _app.DisposeAsync();

    async Task<HttpResponseMessage> Get(string url)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, url);
        if (_jar.Count > 0) req.Headers.Add("Cookie", string.Join("; ", _jar.Select(c => $"{c.Key}={c.Value}")));
        var res = await _client.SendAsync(req);
        foreach (var sc in res.Headers.TryGetValues("Set-Cookie", out var v) ? v : [])
        {
            var nv = sc.Split(';')[0].Split('=', 2);
            if (nv[1] == "") _jar.Remove(nv[0]); else _jar[nv[0]] = nv[1];
        }
        return res;
    }

    // Login, then deliver Doorman's redirect back to the callback with the given state/code.
    async Task<HttpResponseMessage> SignIn(string returnUrl = "/board", Func<string, string>? tamperState = null)
    {
        var login = await Get($"/auth/login?returnUrl={returnUrl}");
        var q = HttpUtility.ParseQueryString(login.Headers.Location!.Query);
        _doorman.Nonce = q["nonce"]!;
        var state = tamperState?.Invoke(q["state"]!) ?? q["state"]!;
        return await Get($"/auth/callback?code=c1&state={Uri.EscapeDataString(state)}");
    }

    [Fact]
    public async Task Login_redirects_to_doorman_with_pkce_and_fixed_scopes()
    {
        var res = await Get("/auth/login");
        var loc = res.Headers.Location!;
        var q = HttpUtility.ParseQueryString(loc.Query);
        Assert.Equal("doorman.test", loc.Host);
        Assert.Equal("workboard", q["client_id"]);
        Assert.Equal("S256", q["code_challenge_method"]);
        Assert.Equal("openid profile offline_access", q["scope"]);
        Assert.Equal("http://localhost/auth/callback", q["redirect_uri"]);
    }

    [Fact]
    public async Task Sign_in_stores_tokens_server_side_and_sets_an_opaque_lax_cookie()
    {
        var res = await SignIn("/board");

        Assert.Equal("/board", res.Headers.Location!.OriginalString);
        var setCookie = res.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("doorman_session="));
        Assert.Contains("samesite=lax", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("at-secret", setCookie);
        Assert.Equal(1, _store.Count);
        Assert.Contains("at-secret", Convert.FromBase64String(_store.Values[0]).Select(b => (char)b).ToArray().AsSpan().ToString().Replace("\0", ""));
        Assert.Equal(new DoormanUser("u1", "Ada", ["admin"]), _hookCalls.Single(), new UserComparer());
    }

    [Fact]
    public async Task Who_am_i_returns_the_user_and_the_local_id_is_on_the_request()
    {
        await SignIn();

        var me = await Get("/auth/user");
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
        var json = JsonDocument.Parse(await me.Content.ReadAsStringAsync()).RootElement;
        Assert.Equal("u1", json.GetProperty("sub").GetString());
        Assert.Equal("Ada", json.GetProperty("name").GetString());
        Assert.Equal("admin", json.GetProperty("roles")[0].GetString());
        Assert.Equal("local-7", await (await Get("/api/me")).Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Without_a_session_api_routes_return_401_not_a_redirect()
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await Get("/auth/user")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Get("/api/me")).StatusCode);
    }

    [Fact]
    public async Task Callback_with_a_wrong_state_does_not_sign_in()
    {
        var res = await SignIn(tamperState: s => s + "x");

        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.Equal(0, _store.Count);
        Assert.Empty(_doorman.TokenRequests);
    }

    [Fact]
    public async Task A_throwing_user_hook_fails_the_request_with_500()
    {
        _hookThrows = true;
        var res = await SignIn();

        Assert.Equal(HttpStatusCode.InternalServerError, res.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Get("/auth/user")).StatusCode);
    }

    [Fact]
    public async Task Callback_with_access_denied_redirects_to_the_denied_path()
    {
        await Get("/auth/login");
        var res = await Get("/auth/callback?error=access_denied");

        Assert.Equal("/auth/denied", res.Headers.Location!.OriginalString);
    }

    [Theory]
    [InlineData("//evil.test")]
    [InlineData("https://evil.test")]
    [InlineData("/\\evil.test")]
    public async Task Return_url_must_be_a_relative_path(string returnUrl)
    {
        var res = await SignIn(Uri.EscapeDataString(returnUrl));

        Assert.Equal("/", res.Headers.Location!.OriginalString);
    }

    sealed class UserComparer : IEqualityComparer<DoormanUser>
    {
        public bool Equals(DoormanUser? a, DoormanUser? b) => a!.Sub == b!.Sub && a.Name == b.Name && a.Roles.SequenceEqual(b.Roles);
        public int GetHashCode(DoormanUser u) => u.Sub.GetHashCode();
    }
}
