using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Web;
using Doorman.Sdk.AspNetCore;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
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
    public string[] Roles = ["admin"];
    public string Name = "Ada";
    public bool RefreshWithIdToken = true;
    public bool EndSession = true;
    public string Audience = "workboard";
    /// <summary>When set, refresh grants get this response instead of new tokens.</summary>
    public Func<HttpResponseMessage>? RefreshFailure;
    public Task? RefreshGate;
    int _refreshes;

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
                end_session_endpoint = EndSession ? Issuer + "/connect/endsession" : null,
            });
        if (path == "/jwks")
            return new(HttpStatusCode.OK) { Content = new StringContent(
                JsonSerializer.Serialize(new { keys = new[] { JsonWebKeyConverter.ConvertFromRSASecurityKey(_key) } }), System.Text.Encoding.UTF8, "application/json") };
        if (path == "/connect/token")
        {
            var form = await req.Content!.ReadAsStringAsync(ct);
            TokenRequests.Add(form);
            var refresh = form.Contains("grant_type=refresh_token");
            if (refresh && RefreshGate is { } gate) await gate;
            if (refresh && RefreshFailure is { } fail) return fail();
            var now = time.GetUtcNow().UtcDateTime;
            var idToken = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = Issuer, Audience = Audience, IssuedAt = now, NotBefore = now, Expires = now.AddMinutes(5),
                Claims = new Dictionary<string, object> { ["sub"] = "u1", ["name"] = Name, ["roles"] = Roles, ["nonce"] = Nonce },
                SigningCredentials = new SigningCredentials(_key, SecurityAlgorithms.RsaSha256),
            });
            if (!refresh) return Json(new { access_token = "at-secret", refresh_token = "rt-secret", id_token = idToken, token_type = "Bearer", expires_in = 300 });
            var n = Interlocked.Increment(ref _refreshes);
            return Json(new Dictionary<string, object?>
            {
                ["access_token"] = $"at-{n}", ["refresh_token"] = $"rt-{n}", ["token_type"] = "Bearer", ["expires_in"] = 300,
                ["id_token"] = RefreshWithIdToken ? idToken : null,
            });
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
    bool _fallbackPolicy;
    string? _postLogout;
    WebApplication _app = null!;
    HttpClient _client = null!;

    public SignInTests() => _doorman = new(_time);

    public ValueTask InitializeAsync() => StartAsync();

    async ValueTask RestartAsync() { await _app.DisposeAsync(); await StartAsync(); }

    async ValueTask StartAsync()
    {
        var b = WebApplication.CreateBuilder();
        b.WebHost.UseTestServer();
        b.Services.AddSingleton<TimeProvider>(_time);
        if (_fallbackPolicy) // a secure-by-default host: every endpoint without its own policy needs a signed-in user
            b.Services.AddAuthorizationBuilder().SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
        else b.Services.AddAuthorization();
        b.Services.AddDoormanSdk(o =>
        {
            o.Issuer = "https://doorman.test";
            o.ClientId = "workboard";
            o.ClientSecret = "s3cret";
            o.RedirectUri = "http://localhost/auth/callback";
            o.SessionStore = _store;
            o.PostLogoutRedirectUri = _postLogout;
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
        _app.MapPost("/api/write", () => "ok").RequireAuthorization();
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

    async Task<HttpResponseMessage> Post(string url, bool csrf = true)
    {
        var req = new HttpRequestMessage(HttpMethod.Post, url);
        if (csrf) req.Headers.Add("X-Requested-With", "fetch");
        if (_jar.Count > 0) req.Headers.Add("Cookie", string.Join("; ", _jar.Select(c => $"{c.Key}={c.Value}")));
        var res = await _client.SendAsync(req);
        foreach (var sc in res.Headers.TryGetValues("Set-Cookie", out var v) ? v : [])
        {
            var nv = sc.Split(';')[0].Split('=', 2);
            if (nv[1] == "") _jar.Remove(nv[0]); else _jar[nv[0]] = nv[1];
        }
        return res;
    }

    [Fact]
    public async Task Logout_deletes_the_session_and_returns_the_end_session_url_with_the_id_token_hint()
    {
        await SignIn();

        var res = await Post("/auth/logout");

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        var url = new Uri(JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement.GetProperty("redirect").GetString()!);
        Assert.Equal("/connect/endsession", url.AbsolutePath);
        Assert.False(string.IsNullOrEmpty(HttpUtility.ParseQueryString(url.Query)["id_token_hint"]));
        Assert.Equal(0, _store.Count);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Get("/auth/user")).StatusCode);
    }

    [Fact]
    public async Task Logout_without_a_session_returns_the_fallback_url()
    {
        var res = await Post("/auth/logout");

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.Equal("/", JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement.GetProperty("redirect").GetString());
    }

    [Fact]
    public async Task Logout_url_carries_the_post_logout_redirect_uri_when_configured()
    {
        _postLogout = "https://app.test/bye";
        await RestartAsync();
        await SignIn();

        var res = await Post("/auth/logout");

        var url = new Uri(JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement.GetProperty("redirect").GetString()!);
        Assert.Equal("https://app.test/bye", HttpUtility.ParseQueryString(url.Query)["post_logout_redirect_uri"]);
    }

    [Fact]
    public async Task Logout_still_succeeds_when_doorman_has_no_end_session_endpoint()
    {
        _doorman.EndSession = false;
        await SignIn();

        var res = await Post("/auth/logout");

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.Equal("/", JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement.GetProperty("redirect").GetString());
        Assert.Equal(0, _store.Count);
    }

    [Fact]
    public async Task Logout_without_the_csrf_header_is_rejected_and_keeps_the_session()
    {
        await SignIn();

        Assert.Equal(HttpStatusCode.Forbidden, (await Post("/auth/logout", csrf: false)).StatusCode);
        Assert.Equal(1, _store.Count);
    }

    [Fact]
    public async Task Writes_to_cookie_authenticated_routes_need_the_header()
    {
        await SignIn();

        Assert.Equal(HttpStatusCode.Forbidden, (await Post("/api/write", csrf: false)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Post("/api/write")).StatusCode);
    }

    [Fact]
    public async Task Callback_with_another_error_responds_400_with_no_detail()
    {
        var res = await Get("/auth/callback?error=server_error&error_description=secret-detail");

        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.Equal("", await res.Content.ReadAsStringAsync());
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
        Assert.Equal(OpenIdConnectResponseMode.Query, _app.Services.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get("Doorman").ResponseMode);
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
    [InlineData("/\t/evil.test")] // browsers drop the tab and read //evil.test
    [InlineData("/\n/evil.test")]
    [InlineData("/a\\b")]
    public async Task Return_url_must_be_a_relative_path(string returnUrl)
    {
        var res = await SignIn(Uri.EscapeDataString(returnUrl));

        Assert.Equal("/", res.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task Remote_sign_out_path_does_not_end_the_session()
    {
        await SignIn();

        await Get("/signout-oidc");

        Assert.Equal(1, _store.Count);
        Assert.Equal(HttpStatusCode.OK, (await Get("/auth/user")).StatusCode);
    }

    [Fact]
    public async Task Auth_routes_work_for_anonymous_callers_under_a_fallback_policy()
    {
        _fallbackPolicy = true;
        await RestartAsync();

        var login = await Get("/auth/login");
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        Assert.StartsWith("https://doorman.test/connect/authorize", login.Headers.Location!.OriginalString);
        Assert.Equal(HttpStatusCode.OK, (await Post("/auth/logout")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Get("/auth/user")).StatusCode);
    }

    // --- refresh ---

    async Task<string> StoredTicket() => System.Text.Encoding.Latin1.GetString(Convert.FromBase64String(_store.Values.Single()));
    int Refreshes => _doorman.TokenRequests.Count(r => r.Contains("grant_type=refresh_token"));
    static HttpResponseMessage Error(HttpStatusCode code, string error) =>
        new(code) { Content = new StringContent($"{{\"error\":\"{error}\"}}", System.Text.Encoding.UTF8, "application/json") };

    [Fact]
    public async Task Refresh_happens_only_once_the_access_token_has_expired()
    {
        await SignIn();

        _time.Advance(TimeSpan.FromSeconds(299));
        Assert.Equal(HttpStatusCode.OK, (await Get("/auth/user")).StatusCode);
        Assert.Equal(0, Refreshes);

        _time.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(HttpStatusCode.OK, (await Get("/auth/user")).StatusCode);
        Assert.Equal(1, Refreshes);
        var form = _doorman.TokenRequests.Last();
        Assert.Contains("refresh_token=rt-secret", form);
        Assert.Contains("client_secret=s3cret", form);
        Assert.Contains("at-1", await StoredTicket());
        Assert.DoesNotContain("at-secret", await StoredTicket());

        await Get("/auth/user"); // fresh again: no second refresh
        Assert.Equal(1, Refreshes);
    }

    [Fact]
    public async Task A_refresh_after_the_ticket_is_half_expired_keeps_the_rotated_tokens()
    {
        await SignIn();

        _time.Advance(TimeSpan.FromDays(8)); // past half of the 14-day ticket: the handler would otherwise slide it
        Assert.Equal(HttpStatusCode.OK, (await Get("/auth/user")).StatusCode);
        Assert.Contains("at-1", await StoredTicket());
        Assert.DoesNotContain("at-secret", await StoredTicket());

        _time.Advance(TimeSpan.FromMinutes(11));
        Assert.Equal(HttpStatusCode.OK, (await Get("/auth/user")).StatusCode);
        Assert.Equal(2, Refreshes);
        Assert.Contains("refresh_token=rt-1", _doorman.TokenRequests.Last()); // rt-secret was already rotated away
    }

    [Fact]
    public async Task Refresh_overwrites_name_and_roles_through_the_user_hook()
    {
        await SignIn();
        _doorman.Roles = ["member"];
        _doorman.Name = "Ada L.";
        _time.Advance(TimeSpan.FromMinutes(6));

        var json = JsonDocument.Parse(await (await Get("/auth/user")).Content.ReadAsStringAsync()).RootElement;
        Assert.Equal("Ada L.", json.GetProperty("name").GetString());
        Assert.Equal(["member"], json.GetProperty("roles").EnumerateArray().Select(r => r.GetString()));
        Assert.Equal(2, _hookCalls.Count);
        Assert.Equal("local-7", await (await Get("/api/me")).Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Refresh_without_an_id_token_skips_the_hook_and_keeps_the_roles()
    {
        await SignIn();
        _doorman.RefreshWithIdToken = false;
        _time.Advance(TimeSpan.FromMinutes(6));

        var json = JsonDocument.Parse(await (await Get("/auth/user")).Content.ReadAsStringAsync()).RootElement;
        Assert.Equal("admin", json.GetProperty("roles")[0].GetString());
        Assert.Single(_hookCalls);
        Assert.Contains("at-1", await StoredTicket());
    }

    [Fact]
    public async Task Invalid_grant_deletes_the_app_session()
    {
        await SignIn();
        _doorman.RefreshFailure = () => Error(HttpStatusCode.BadRequest, "invalid_grant");
        _time.Advance(TimeSpan.FromMinutes(6));

        Assert.Equal(HttpStatusCode.Unauthorized, (await Get("/auth/user")).StatusCode);
        Assert.Equal(0, _store.Count);
        Assert.Empty(_jar);
    }

    [Theory]
    [InlineData(HttpStatusCode.InternalServerError, "server_error")]
    [InlineData(HttpStatusCode.Unauthorized, "invalid_client")]
    public async Task Other_failures_return_503_and_keep_the_session(HttpStatusCode code, string error)
    {
        await SignIn();
        _doorman.RefreshFailure = () => Error(code, error);
        _time.Advance(TimeSpan.FromMinutes(6));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await Get("/auth/user")).StatusCode);
        Assert.Equal(1, _store.Count);

        _doorman.RefreshFailure = null; // Doorman recovers: the same session works again
        Assert.Equal(HttpStatusCode.OK, (await Get("/auth/user")).StatusCode);
    }

    [Fact]
    public async Task A_transport_error_returns_503_and_keeps_the_session()
    {
        await SignIn();
        _doorman.RefreshFailure = () => throw new HttpRequestException("down");
        _time.Advance(TimeSpan.FromMinutes(6));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await Get("/auth/user")).StatusCode);
        Assert.Equal(1, _store.Count);
    }

    [Fact]
    public async Task New_tokens_are_saved_even_when_the_user_hook_throws()
    {
        await SignIn();
        _hookThrows = true;
        _time.Advance(TimeSpan.FromMinutes(6));

        await Assert.ThrowsAnyAsync<Exception>(() => Get("/auth/user"));
        Assert.Contains("rt-1", await StoredTicket());
    }

    [Fact]
    public async Task A_failed_user_hook_is_retried_on_the_next_request_without_another_refresh()
    {
        await SignIn();
        _doorman.Roles = ["member"];
        _hookThrows = true;
        _time.Advance(TimeSpan.FromMinutes(6));
        await Assert.ThrowsAnyAsync<Exception>(() => Get("/auth/user"));

        _hookThrows = false;
        var json = JsonDocument.Parse(await (await Get("/auth/user")).Content.ReadAsStringAsync()).RootElement;
        Assert.Equal("member", json.GetProperty("roles")[0].GetString());
        Assert.Equal(1, Refreshes);
        Assert.Equal(2, _hookCalls.Count);
    }

    [Fact]
    public async Task An_invalid_id_token_returns_503_but_keeps_the_rotated_tokens()
    {
        await SignIn();
        _doorman.Audience = "someone-else";
        _time.Advance(TimeSpan.FromMinutes(6));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await Get("/auth/user")).StatusCode);
        Assert.Contains("rt-1", await StoredTicket());

        // The stored ID token is retried, not refreshed again; once it expires the next refresh uses the saved rt-1.
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await Get("/auth/user")).StatusCode);
        Assert.Equal(1, Refreshes);
        _doorman.Audience = "workboard";
        _time.Advance(TimeSpan.FromMinutes(6));
        Assert.Equal(HttpStatusCode.OK, (await Get("/auth/user")).StatusCode);
        Assert.Contains("refresh_token=rt-1", _doorman.TokenRequests.Last());
    }

    [Fact]
    public async Task Concurrent_requests_trigger_exactly_one_refresh()
    {
        await SignIn();
        var gate = new TaskCompletionSource();
        _doorman.RefreshGate = gate.Task;
        _time.Advance(TimeSpan.FromMinutes(6));

        var calls = Enumerable.Range(0, 5).Select(_ => Get("/auth/user")).ToList();
        while (Refreshes == 0) await Task.Delay(10); // the first request is in the flight, held at the gate
        await Task.Delay(50); // let the others pile up; any that arrive later find the ticket already fresh
        gate.SetResult();

        Assert.All(await Task.WhenAll(calls), r => Assert.Equal(HttpStatusCode.OK, r.StatusCode));
        Assert.Equal(1, Refreshes);
    }

    sealed class UserComparer : IEqualityComparer<DoormanUser>
    {
        public bool Equals(DoormanUser? a, DoormanUser? b) => a!.Sub == b!.Sub && a.Name == b.Name && a.Roles.SequenceEqual(b.Roles);
        public int GetHashCode(DoormanUser u) => u.Sub.GetHashCode();
    }
}
