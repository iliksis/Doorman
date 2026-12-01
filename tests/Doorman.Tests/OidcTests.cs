using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;

namespace Doorman.Tests;

public class OidcTests : IClassFixture<DoormanFactory>
{
    private const string Password = "correct horse battery";
    private const string Redirect = "https://app.example/callback";
    private readonly DoormanFactory _f;
    public OidcTests(DoormanFactory f) => _f = f;

    [Fact]
    public async Task Code_flow_with_pkce_signs_a_user_in_and_audits_first_issuance_once()
    {
        string userId;
        using (var scope = _f.Services.CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>();
            var u = new DoormanUser { UserName = "alice", DisplayName = "Alice A." };
            Assert.True((await users.CreateAsync(u, Password)).Succeeded);
            userId = u.Id;
            await scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>().CreateAsync(new OpenIddictApplicationDescriptor
            {
                ClientId = "testapp", ClientSecret = "s3cret", RedirectUris = { new Uri(Redirect) },
                Permissions =
                {
                    OpenIddictConstants.Permissions.Endpoints.Authorization, OpenIddictConstants.Permissions.Endpoints.Token,
                    OpenIddictConstants.Permissions.GrantTypes.AuthorizationCode, OpenIddictConstants.Permissions.GrantTypes.RefreshToken,
                    OpenIddictConstants.Permissions.ResponseTypes.Code,
                    OpenIddictConstants.Permissions.Scopes.Profile, "scp:offline_access",
                },
            });
            var grants = scope.ServiceProvider.GetRequiredService<GrantService>();
            await grants.CreateRoleAsync("testapp", "USER", "test");
            await grants.SetGrantAsync(userId, "testapp", "USER", "test");
        }

        var verifier = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var challenge = Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var c = _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        var authorize = "/connect/authorize?client_id=testapp&response_type=code&scope=openid%20profile%20offline_access" +
            $"&redirect_uri={Uri.EscapeDataString(Redirect)}&state=xyz&code_challenge={challenge}&code_challenge_method=S256";
        var r = await c.GetAsync(authorize);
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        var loginUrl = r.Headers.Location!.OriginalString;
        Assert.Contains("/login", loginUrl);

        var page = await c.GetStringAsync(loginUrl);
        var token = Regex.Match(page, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        var returnUrl = System.Web.HttpUtility.HtmlDecode(Regex.Match(page, "name=\"ReturnUrl\"[^>]*value=\"([^\"]*)\"").Groups[1].Value);
        r = await c.PostAsync(loginUrl, new FormUrlEncodedContent(new Dictionary<string, string>
            { ["Username"] = "alice", ["Password"] = Password, ["ReturnUrl"] = returnUrl, ["__RequestVerificationToken"] = token }));
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);

        r = await c.GetAsync(r.Headers.Location!.OriginalString);
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        var back = r.Headers.Location!;
        Assert.StartsWith(Redirect, back.OriginalString);
        var query = System.Web.HttpUtility.ParseQueryString(back.Query);
        Assert.Equal("xyz", query["state"]);

        async Task<JsonElement> Exchange(string code)
        {
            var res = await c.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = Redirect,
                ["client_id"] = "testapp", ["client_secret"] = "s3cret", ["code_verifier"] = verifier,
            }));
            Assert.Equal(HttpStatusCode.OK, res.StatusCode);
            return JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement;
        }

        var tokens = await Exchange(query["code"]!);
        Assert.False(string.IsNullOrEmpty(tokens.GetProperty("access_token").GetString()));
        Assert.False(string.IsNullOrEmpty(tokens.GetProperty("refresh_token").GetString()));
        Assert.InRange(tokens.GetProperty("expires_in").GetInt32(), 599, 600);
        var payload = tokens.GetProperty("id_token").GetString()!.Split('.')[1].Replace('-', '+').Replace('_', '/');
        var id = JsonDocument.Parse(Convert.FromBase64String(payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '='))).RootElement;
        Assert.Equal(userId, id.GetProperty("sub").GetString());
        Assert.Equal("Alice A.", id.GetProperty("name").GetString());

        using var scope2 = _f.Services.CreateScope();
        var db = scope2.ServiceProvider.GetRequiredService<DoormanDbContext>();
        var sid = (await db.UserSessions.SingleAsync(x => x.UserId == userId)).Id;
        var props = await db.Set<OpenIddict.EntityFrameworkCore.Models.OpenIddictEntityFrameworkCoreAuthorization>().Select(a => a.Properties).SingleAsync();
        Assert.Contains(sid, props);
        var audit = await db.AuditEvents.Where(e => e.EventType == "token.first_issued").ToListAsync();
        Assert.Equal("testapp", Assert.Single(audit).AppId);

        // A second authorization in the same Session and App doesn't audit again.
        r = await c.GetAsync(authorize);
        var code2 = System.Web.HttpUtility.ParseQueryString(r.Headers.Location!.Query)["code"]!;
        await Exchange(code2);
        Assert.Single(await db.AuditEvents.Where(e => e.EventType == "token.first_issued").ToListAsync());
    }

    private async Task SeedApp(string clientId)
    {
        using var scope = _f.Services.CreateScope();
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        if (await apps.FindByClientIdAsync(clientId) is not null) return;
        await apps.CreateAsync(new OpenIddictApplicationDescriptor
        {
            ClientId = clientId, ClientSecret = "s3cret", RedirectUris = { new Uri(Redirect) },
            Permissions =
            {
                OpenIddictConstants.Permissions.Endpoints.Authorization, OpenIddictConstants.Permissions.Endpoints.Token,
                OpenIddictConstants.Permissions.GrantTypes.AuthorizationCode, OpenIddictConstants.Permissions.ResponseTypes.Code,
            },
        });
    }

    [Fact]
    public async Task Authorize_without_pkce_challenge_is_rejected()
    {
        await SeedApp("pkce-app");
        var c = _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var r = await c.GetAsync($"/connect/authorize?client_id=pkce-app&response_type=code&scope=openid&redirect_uri={Uri.EscapeDataString(Redirect)}");
        // Errors go back to the redirect_uri, never to the login page.
        Assert.DoesNotContain("/login", r.Headers.Location?.OriginalString ?? "");
        Assert.NotEqual(HttpStatusCode.OK, r.StatusCode);
        Assert.Contains("invalid_request", (r.Headers.Location?.OriginalString ?? "") + await r.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Token_exchange_with_wrong_code_verifier_fails()
    {
        await SeedApp("pkce-app");
        var c = _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var res = await c.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = "bogus", ["redirect_uri"] = Redirect,
            ["client_id"] = "pkce-app", ["client_secret"] = "s3cret", ["code_verifier"] = "wrong",
        }));
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.Contains("invalid_grant", await res.Content.ReadAsStringAsync());
    }
}
