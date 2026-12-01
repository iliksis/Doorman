using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Doorman.Tests;

public class HardeningTests : IClassFixture<DoormanFactory>
{
    private readonly DoormanFactory _f;
    public HardeningTests(DoormanFactory f) => _f = f;

    private HttpClient Client(string ip)
    {
        var c = _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        c.DefaultRequestHeaders.Add("Fly-Client-IP", ip);
        return c;
    }

    private static Task<HttpResponseMessage> Post(HttpClient c, string url) =>
        c.PostAsync(url, new FormUrlEncodedContent(new Dictionary<string, string>()));

    [Fact]
    public async Task Login_post_is_limited_to_60_per_ip_with_retry_after()
    {
        var c = Client("10.0.0.1");
        for (var i = 0; i < 60; i++) Assert.NotEqual(HttpStatusCode.TooManyRequests, (await Post(c, "/login")).StatusCode);
        var r = await Post(c, "/login");
        Assert.Equal(HttpStatusCode.TooManyRequests, r.StatusCode);
        Assert.True(r.Headers.Contains("Retry-After"));
        // Another IP has its own budget; GETs are never limited.
        Assert.NotEqual(HttpStatusCode.TooManyRequests, (await Post(Client("10.0.0.2"), "/login")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await c.GetAsync("/login")).StatusCode);
    }

    [Fact]
    public async Task Trailing_slash_does_not_bypass_the_limit()
    {
        var c = Client("10.0.4.1");
        for (var i = 0; i < 60; i++) await Post(c, "/login/");
        Assert.Equal(HttpStatusCode.TooManyRequests, (await Post(c, "/login")).StatusCode);
    }

    [Fact]
    public async Task Introspect_and_revoke_share_the_token_limit()
    {
        var c = Client("10.0.5.1");
        for (var i = 0; i < 300; i++) { await Post(c, "/connect/introspect"); await Post(c, "/connect/revoke"); }
        Assert.Equal(HttpStatusCode.TooManyRequests, (await Post(c, "/connect/token")).StatusCode);
    }

    [Fact]
    public async Task Register_post_is_limited_to_10()
    {
        var c = Client("10.0.1.1");
        for (var i = 0; i < 10; i++) Assert.NotEqual(HttpStatusCode.TooManyRequests, (await Post(c, "/register")).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await Post(c, "/register")).StatusCode);
    }

    [Fact]
    public async Task Token_post_allows_600_then_429()
    {
        var c = Client("10.0.2.1");
        for (var i = 0; i < 600; i++) Assert.NotEqual(HttpStatusCode.TooManyRequests, (await Post(c, "/connect/token")).StatusCode);
        var r = await Post(c, "/connect/token");
        Assert.Equal(HttpStatusCode.TooManyRequests, r.StatusCode);
        Assert.True(r.Headers.Contains("Retry-After"));
    }

    [Fact]
    public async Task Responses_carry_csp_without_inline_allowance()
    {
        var r = await Client("10.0.3.1").GetAsync("/login");
        var csp = string.Join(";", r.Headers.GetValues("Content-Security-Policy"));
        Assert.Equal("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'", csp);
        Assert.DoesNotContain("unsafe-inline", csp);
        var html = await r.Content.ReadAsStringAsync();
        Assert.DoesNotContain(" style=", html);
        Assert.DoesNotMatch(@"<script(?![^>]*\bsrc=)", html);
    }

    [Fact]
    public async Task Csp_form_action_lists_registered_redirect_origins()
    {
        // Own factory: the CSP is cached per host, so other tests must not have warmed it.
        using var f = new DoormanFactory();
        using var scope = f.Services.CreateScope();
        var apps = scope.ServiceProvider.GetRequiredService<OpenIddict.Abstractions.IOpenIddictApplicationManager>();
        await apps.CreateAsync(new OpenIddict.Abstractions.OpenIddictApplicationDescriptor
            { ClientId = "csp-app", RedirectUris = { new Uri("https://app.example.com/cb") } });
        var csp = (await f.CreateClient().GetAsync("/login")).Headers.GetValues("Content-Security-Policy").Single();
        Assert.EndsWith("form-action 'self' https://app.example.com", csp);
    }

    [Fact]
    public async Task Hsts_is_one_year_without_subdomains_or_preload()
    {
        var c = _f.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://doorman.example") });
        var h = string.Join(";", (await c.GetAsync("/login")).Headers.GetValues("Strict-Transport-Security"));
        Assert.Equal("max-age=31536000", h);
    }
}
