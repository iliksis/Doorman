using System.Net;
using System.Text.RegularExpressions;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;

namespace Doorman.Tests;

public class AdminAppsTests : IClassFixture<DoormanFactory>
{
    private const string Password = "correct horse battery";
    private readonly DoormanFactory _f;
    public AdminAppsTests(DoormanFactory f) => _f = f;

    private async Task<(HttpClient C, string UserId)> SignedInAs(bool admin)
    {
        var name = "u" + Guid.NewGuid().ToString("N")[..8];
        var user = new DoormanUser { UserName = name, IsAdmin = admin };
        using (var scope = _f.Services.CreateScope())
            Assert.True((await scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>().CreateAsync(user, Password)).Succeeded);
        var c = _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var r = await c.PostAsync("/login", Form(await Token(c, "/login"), ("Username", name), ("Password", Password)));
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        return (c, user.Id);
    }

    private static async Task<string> Token(HttpClient c, string url) =>
        Regex.Match(await c.GetStringAsync(url), "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;

    private static FormUrlEncodedContent Form(string token, params (string, string)[] fields) =>
        new(fields.Select(f => KeyValuePair.Create(f.Item1, f.Item2)).Append(KeyValuePair.Create("__RequestVerificationToken", token)));

    private static string Secret(string html) => System.Net.WebUtility.HtmlDecode(Regex.Match(html, "<code id=\"secret\">([^<]+)</code>").Groups[1].Value);

    private async Task<string> CreateApp(HttpClient c, string id, bool confidential = true)
    {
        var fields = new List<(string, string)> { ("clientId", id), ("redirectUris", "https://app.example/cb"), };
        if (confidential) fields.Add(("confidential", "true"));
        var r = await c.PostAsync("/admin/apps", Form(await Token(c, "/admin/apps"), [.. fields]));
        return await r.Content.ReadAsStringAsync();
    }

    private async Task<string> Post(HttpClient c, string handler, string id, params (string, string)[] fields)
    {
        var r = await c.PostAsync($"/admin/apps/{id}?handler={handler}", Form(await Token(c, $"/admin/apps/{id}"), fields));
        return r.StatusCode == HttpStatusCode.Redirect ? "REDIRECT " + r.Headers.Location : await r.Content.ReadAsStringAsync();
    }

    [Fact]
    public async Task Non_admin_gets_403_on_every_page_and_post()
    {
        var (c, _) = await SignedInAs(false);
        Assert.Equal(HttpStatusCode.Forbidden, (await c.GetAsync("/admin/apps")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await c.GetAsync("/admin/apps/whatever")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await c.PostAsync("/admin/apps", Form("x", ("clientId", "evil")))).StatusCode);
        foreach (var h in new[] { "Renew", "AddRole", "DeleteRole", "Delete" })
            Assert.Equal(HttpStatusCode.Forbidden, (await c.PostAsync($"/admin/apps/any?handler={h}", Form("x", ("name", "R")))).StatusCode);
        var anon = _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        Assert.Equal(HttpStatusCode.Redirect, (await anon.GetAsync("/admin/apps")).StatusCode);
    }

    [Theory]
    [InlineData("/cb")]
    [InlineData("javascript:alert(1)")]
    [InlineData("http://evil.example/cb")]
    [InlineData("https://app.example/cb#frag")]
    public async Task Bad_redirect_uris_are_rejected_not_500(string uri)
    {
        var (c, _) = await SignedInAs(true);
        var r = await c.PostAsync("/admin/apps", Form(await Token(c, "/admin/apps"), ("clientId", "uri-app"), ("redirectUris", uri)));
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Contains("not an absolute https URI", await r.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Awkward_client_ids_and_missing_redirect_uris_are_rejected_and_loopback_http_is_allowed()
    {
        var (c, _) = await SignedInAs(true);
        var t = await Token(c, "/admin/apps");
        Assert.Contains("Client ID must be", await (await c.PostAsync("/admin/apps", Form(t, ("clientId", "a/b"), ("redirectUris", "https://x/cb")))).Content.ReadAsStringAsync());
        Assert.Contains("At least one redirect URI", await (await c.PostAsync("/admin/apps", Form(t, ("clientId", "no-uri"), ("redirectUris", "")))).Content.ReadAsStringAsync());
        var ok = await c.PostAsync("/admin/apps", Form(t, ("clientId", "local-app"), ("redirectUris", "http://localhost:5000/cb")));
        Assert.Contains("created", await ok.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Secret_responses_are_no_store_audited_with_ip_and_never_audit_the_secret()
    {
        var (c, _) = await SignedInAs(true);
        c.DefaultRequestHeaders.Add("Fly-Client-IP", "203.0.113.7"); // TrustFlyClientIp is on in the test host
        var r = await c.PostAsync("/admin/apps", Form(await Token(c, "/admin/apps"), ("clientId", "audit-app"), ("redirectUris", "https://x/cb"), ("confidential", "true")));
        Assert.Contains("no-store", r.Headers.CacheControl?.ToString());
        var secret = Secret(await r.Content.ReadAsStringAsync());
        using var scope = _f.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DoormanDbContext>();
        var ev = await db.AuditEvents.SingleAsync(e => e.EventType == "app.created" && e.AppId == "audit-app");
        Assert.Equal("203.0.113.7", ev.Ip);
        Assert.DoesNotContain(secret, ev.Details ?? "");
    }

    [Fact]
    public async Task Renew_on_a_public_client_is_refused()
    {
        var (c, _) = await SignedInAs(true);
        await CreateApp(c, "pub-renew", confidential: false);
        Assert.Contains("Public clients have no secret", await Post(c, "Renew", "pub-renew"));
    }

    [Fact]
    public async Task Create_confidential_app_shows_the_secret_once_and_stores_it_hashed()
    {
        var (c, _) = await SignedInAs(true);
        var secret = Secret(await CreateApp(c, "conf-app"));
        Assert.NotEmpty(secret);
        Assert.DoesNotContain(secret, await c.GetStringAsync("/admin/apps/conf-app"));
        using var scope = _f.Services.CreateScope();
        var m = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var app = (await m.FindByClientIdAsync("conf-app"))!;
        Assert.True(await m.ValidateClientSecretAsync(app, secret));
        Assert.Contains(new Uri("https://app.example/cb"), (await m.GetRedirectUrisAsync(app)).Select(u => new Uri(u)));
    }

    [Fact]
    public async Task Create_public_app_has_no_secret_and_duplicate_or_bad_input_is_rejected()
    {
        var (c, _) = await SignedInAs(true);
        var html = await CreateApp(c, "pub-app", confidential: false);
        Assert.Contains("Public client: no secret", html);
        Assert.Contains("already exists", await CreateApp(c, "pub-app"));
        var r = await c.PostAsync("/admin/apps", Form(await Token(c, "/admin/apps"), ("clientId", "bad-app"), ("redirectUris", "not a uri")));
        Assert.Contains("not an absolute https URI", await r.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Renew_replaces_the_secret()
    {
        var (c, _) = await SignedInAs(true);
        var old = Secret(await CreateApp(c, "renew-app"));
        var fresh = Secret(await Post(c, "Renew", "renew-app"));
        Assert.NotEqual(old, fresh);
        using var scope = _f.Services.CreateScope();
        var m = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        var app = (await m.FindByClientIdAsync("renew-app"))!;
        Assert.True(await m.ValidateClientSecretAsync(app, fresh));
        Assert.False(await m.ValidateClientSecretAsync(app, old));
    }

    [Fact]
    public async Task Roles_can_be_created_and_deleted_but_not_while_granted()
    {
        var (c, uid) = await SignedInAs(true);
        await CreateApp(c, "role-app");
        Assert.Contains("<li>EDITOR", await Post(c, "AddRole", "role-app", ("name", "EDITOR")));
        Assert.Contains("already exists", await Post(c, "AddRole", "role-app", ("name", "EDITOR")));
        using (var scope = _f.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<GrantService>().SetGrantAsync(uid, "role-app", "EDITOR", "test");
        Assert.Contains("still granted", await Post(c, "DeleteRole", "role-app", ("name", "EDITOR")));
        using (var scope = _f.Services.CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<GrantService>().RemoveGrantAsync(uid, "role-app", "test");
            Assert.True(await scope.ServiceProvider.GetRequiredService<DoormanDbContext>().AppRoles.AnyAsync(r => r.AppId == "role-app"));
        }
        Assert.DoesNotContain("EDITOR", await Post(c, "DeleteRole", "role-app", ("name", "EDITOR")));
    }

    [Fact]
    public async Task Delete_confirmation_shows_affected_users_then_deletes_the_app()
    {
        var (c, uid) = await SignedInAs(true);
        await CreateApp(c, "del-app");
        await Post(c, "AddRole", "del-app", ("name", "USER"));
        using (var scope = _f.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<GrantService>().SetGrantAsync(uid, "del-app", "USER", "test");
        Assert.Matches(@"affects <strong>1</strong> user", await c.GetStringAsync("/admin/apps/del-app?confirmDelete=true"));
        Assert.StartsWith("REDIRECT", await Post(c, "Delete", "del-app"));
        using var s = _f.Services.CreateScope();
        Assert.Null(await s.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>().FindByClientIdAsync("del-app"));
        var db = s.ServiceProvider.GetRequiredService<DoormanDbContext>();
        Assert.False(await db.Grants.AnyAsync(g => g.AppId == "del-app"));
        Assert.Equal(HttpStatusCode.NotFound, (await c.GetAsync("/admin/apps/del-app")).StatusCode);
    }
}
