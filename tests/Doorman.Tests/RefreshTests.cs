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

public class RefreshTests : IClassFixture<DoormanFactory>
{
    private const string Password = "correct horse battery";
    private const string Redirect = "https://app.example/callback";
    private readonly DoormanFactory _f;
    public RefreshTests(DoormanFactory f) => _f = f;

    private async Task<(HttpClient C, string Refresh, string UserId, string IdToken)> SignInAsync(string? role = "EDITOR", string clientId = "rapp", Func<string, Task>? beforeExchange = null)
    {
        var name = $"user{Guid.NewGuid():N}";
        string userId;
        using (var scope = _f.Services.CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>();
            var u = new DoormanUser { UserName = name, DisplayName = name };
            Assert.True((await users.CreateAsync(u, Password)).Succeeded);
            userId = u.Id;
            var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            if (await apps.FindByClientIdAsync(clientId) is null)
                await apps.CreateAsync(new OpenIddictApplicationDescriptor
                {
                    ClientId = clientId, ClientSecret = "s3cret", RedirectUris = { new Uri(Redirect) },
                    Permissions =
                    {
                        OpenIddictConstants.Permissions.Endpoints.Authorization, OpenIddictConstants.Permissions.Endpoints.Token,
                        OpenIddictConstants.Permissions.Endpoints.Revocation, OpenIddictConstants.Permissions.Endpoints.Introspection,
                        OpenIddictConstants.Permissions.Endpoints.EndSession,
                        OpenIddictConstants.Permissions.GrantTypes.AuthorizationCode, OpenIddictConstants.Permissions.GrantTypes.RefreshToken,
                        OpenIddictConstants.Permissions.ResponseTypes.Code, OpenIddictConstants.Permissions.Scopes.Profile, "scp:offline_access",
                    },
                });
            if (role is not null)
            {
                var grants = scope.ServiceProvider.GetRequiredService<GrantService>();
                var db = scope.ServiceProvider.GetRequiredService<DoormanDbContext>();
                foreach (var rn in new[] { "EDITOR", "ADMIN" })
                    if (!await db.AppRoles.AnyAsync(x => x.AppId == clientId && x.Name == rn)) await grants.CreateRoleAsync(clientId, rn, "test");
                await grants.SetGrantAsync(userId, clientId, role, "test");
            }
        }
        static string B64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var verifier = B64(RandomNumberGenerator.GetBytes(32));
        var challenge = B64(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        var c = _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var r = await c.GetAsync($"/connect/authorize?client_id={clientId}&response_type=code&scope=openid%20profile%20offline_access" +
            $"&redirect_uri={Uri.EscapeDataString(Redirect)}&code_challenge={challenge}&code_challenge_method=S256");
        var loginUrl = r.Headers.Location!.OriginalString;
        var page = await c.GetStringAsync(loginUrl);
        var token = Regex.Match(page, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        var returnUrl = System.Web.HttpUtility.HtmlDecode(Regex.Match(page, "name=\"ReturnUrl\"[^>]*value=\"([^\"]*)\"").Groups[1].Value);
        r = await c.PostAsync(loginUrl, new FormUrlEncodedContent(new Dictionary<string, string>
            { ["Username"] = name, ["Password"] = Password, ["ReturnUrl"] = returnUrl, ["__RequestVerificationToken"] = token }));
        r = await c.GetAsync(r.Headers.Location!.OriginalString);
        var query = System.Web.HttpUtility.ParseQueryString(r.Headers.Location!.Query);
        if (role is null) return (c, query["error"]!, userId, "");
        var code = query["code"]!;
        if (beforeExchange is not null) await beforeExchange(userId);
        var res = await c.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = code, ["redirect_uri"] = Redirect,
            ["client_id"] = clientId, ["client_secret"] = "s3cret", ["code_verifier"] = verifier,
        }));
        if (!res.IsSuccessStatusCode) return (c, await res.Content.ReadAsStringAsync(), userId, "");
        var json = JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement;
        return (c, json.GetProperty("refresh_token").GetString()!, userId, json.GetProperty("id_token").GetString()!);
    }

    private static Task<HttpResponseMessage> Refresh(HttpClient c, string refresh, string clientId = "rapp") =>
        c.PostAsync("/connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
            { ["grant_type"] = "refresh_token", ["refresh_token"] = refresh, ["client_id"] = clientId, ["client_secret"] = "s3cret" }));

    private async Task AssertRejected(HttpClient c, string refresh, string reason)
    {
        var res = await Refresh(c, refresh);
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.Contains("invalid_grant", await res.Content.ReadAsStringAsync());
        using var scope = _f.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DoormanDbContext>();
        Assert.Contains(await db.AuditEvents.Where(e => e.EventType == "refresh.rejected").ToListAsync(), e => e.Details!.Contains(reason));
    }

    [Fact]
    public async Task Refresh_keeps_the_session_alive()
    {
        var (c, refresh, _, _) = await SignInAsync();
        _f.Time.Advance(TimeSpan.FromDays(10));
        var res = await Refresh(c, refresh);
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        // Without the last-seen bump, 10 + 10 days of inactivity would have ended the Session.
        _f.Time.Advance(TimeSpan.FromDays(10));
        var next = JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement.GetProperty("refresh_token").GetString()!;
        Assert.Equal(HttpStatusCode.OK, (await Refresh(c, next)).StatusCode);
    }

    [Fact]
    public async Task Refresh_fails_after_session_revoked()
    {
        var (c, refresh, userId, _) = await SignInAsync();
        using (var scope = _f.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DoormanDbContext>();
            await scope.ServiceProvider.GetRequiredService<SessionService>().RevokeAsync(userId, (await db.UserSessions.SingleAsync(s => s.UserId == userId)).Id, SessionEndReason.RevokedByUser, "user", null, null);
        }
        await AssertRejected(c, refresh, "session revoked");
    }

    [Fact]
    public async Task Code_exchange_fails_after_session_revoked()
    {
        var (_, body, userId, _) = await SignInAsync(beforeExchange: async uid =>
        {
            using var scope = _f.Services.CreateScope();
            await scope.ServiceProvider.GetRequiredService<SessionService>().RevokeAllAsync(uid, SessionEndReason.RevokedByUser, "user", null, null);
        });
        Assert.Contains("invalid_grant", body);
        using var s = _f.Services.CreateScope();
        var db = s.ServiceProvider.GetRequiredService<DoormanDbContext>();
        var e = await db.AuditEvents.SingleAsync(x => x.EventType == "code.rejected" && x.UserId == userId);
        Assert.Contains("session revoked", e.Details);
        Assert.False(await db.AuditEvents.AnyAsync(x => x.EventType == "token.first_issued" && x.UserId == userId));
    }

    [Fact]
    public async Task Access_without_a_Session_claim_is_rejected()
    {
        var (_, _, userId, _) = await SignInAsync();
        using var scope = _f.Services.CreateScope();
        var (role, reason) = await scope.ServiceProvider.GetRequiredService<AppAccess>().CheckAsync(userId, null, "rapp");
        Assert.Null(role);
        Assert.Equal("session missing", reason);
    }

    [Fact]
    public async Task Refresh_fails_after_session_expires()
    {
        var (c, refresh, userId, _) = await SignInAsync();
        // Age the Session row, not the clock: the refresh token itself would expire first.
        using (var scope = _f.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DoormanDbContext>();
            var s = await db.UserSessions.SingleAsync(x => x.UserId == userId);
            s.LastSeen = s.LastSeen.AddDays(-15);
            await db.SaveChangesAsync();
        }
        await AssertRejected(c, refresh, "session expired");
    }

    [Fact]
    public async Task Refresh_fails_after_user_deactivated()
    {
        var (c, refresh, userId, _) = await SignInAsync();
        using (var scope = _f.Services.CreateScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>();
            var u = (await users.FindByIdAsync(userId))!;
            u.IsDeactivated = true;
            await users.UpdateAsync(u);
        }
        await AssertRejected(c, refresh, "user deactivated");
    }

    [Fact]
    public async Task End_session_ends_the_session_and_blocks_refresh()
    {
        var (c, refresh, userId, idToken) = await SignInAsync();
        // A bare GET (e.g. an <img> on another site) must not end the Session.
        await c.GetAsync("/connect/endsession");
        using (var scope = _f.Services.CreateScope())
            Assert.Null((await scope.ServiceProvider.GetRequiredService<DoormanDbContext>().UserSessions.SingleAsync(s => s.UserId == userId)).RevokedAt);
        await c.GetAsync("/connect/endsession?id_token_hint=" + idToken);
        using (var scope = _f.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<DoormanDbContext>();
            Assert.NotNull((await db.UserSessions.SingleAsync(s => s.UserId == userId)).RevokedAt);
        }
        await AssertRejected(c, refresh, "session revoked");
    }

    [Fact]
    public async Task Introspection_and_revocation_work_for_a_confidential_client()
    {
        var (c, refresh, _, _) = await SignInAsync();
        var form = () => new FormUrlEncodedContent(new Dictionary<string, string>
            { ["client_id"] = "rapp", ["client_secret"] = "s3cret", ["token"] = refresh });
        Assert.Equal(HttpStatusCode.OK, (await c.PostAsync("/connect/introspect", form())).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await c.PostAsync("/connect/revoke", form())).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await Refresh(c, refresh)).StatusCode);
    }

    [Fact]
    public async Task Prune_removes_authorizations_once_tokens_are_gone()
    {
        await SignInAsync();
        using var scope = _f.Services.CreateScope();
        var future = DateTimeOffset.UtcNow.AddDays(60);
        var tokens = scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>();
        // Valid tokens only go away once expired (14 days of real time); revoking stands in for that.
        await foreach (var t in tokens.ListAsync()) await tokens.TryRevokeAsync(t);
        await tokens.PruneAsync(future);
        Assert.Equal(0, await tokens.CountAsync());
        await scope.ServiceProvider.GetRequiredService<IOpenIddictAuthorizationManager>().PruneAsync(future);
        Assert.Equal(0, await scope.ServiceProvider.GetRequiredService<IOpenIddictAuthorizationManager>().CountAsync());
    }

    private static string[] Roles(string idToken)
    {
        var p = idToken.Split('.')[1].Replace('-', '+').Replace('_', '/');
        var json = JsonDocument.Parse(Convert.FromBase64String(p.PadRight(p.Length + (4 - p.Length % 4) % 4, '='))).RootElement;
        return json.GetProperty("roles").EnumerateArray().Select(e => e.GetString()!).ToArray();
    }

    private static async Task<string> IdToken(HttpResponseMessage res) =>
        JsonDocument.Parse(await res.Content.ReadAsStringAsync()).RootElement.GetProperty("id_token").GetString()!;

    [Fact]
    public async Task Authorize_without_a_grant_is_access_denied()
    {
        var (_, error, _, _) = await SignInAsync(role: null);
        Assert.Equal("access_denied", error);
    }

    [Fact]
    public async Task Token_holds_only_the_apps_role_and_a_changed_role_shows_on_refresh()
    {
        var (c, refresh, userId, idToken) = await SignInAsync("EDITOR");
        Assert.Equal(["EDITOR"], Roles(idToken));
        using (var scope = _f.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<GrantService>().SetGrantAsync(userId, "rapp", "ADMIN", "test");
        var res = await Refresh(c, refresh);
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.Equal(["ADMIN"], Roles(await IdToken(res)));
    }

    [Fact]
    public async Task Removed_grant_fails_the_next_refresh_and_revokes_the_authorization()
    {
        var (c, refresh, userId, _) = await SignInAsync();
        using (var scope = _f.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<GrantService>().RemoveGrantAsync(userId, "rapp", "test");
        var res = await Refresh(c, refresh);
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.Contains("invalid_grant", await res.Content.ReadAsStringAsync());
        using var s2 = _f.Services.CreateScope();
        var db = s2.ServiceProvider.GetRequiredService<DoormanDbContext>();
        Assert.Contains(await db.AuditEvents.Where(e => e.EventType == "grant.removed").ToListAsync(), e => e.UserId == userId);
    }

    [Fact]
    public async Task Deleting_an_app_removes_its_grants_and_roles_and_revokes_tokens()
    {
        var (c, refresh, userId, _) = await SignInAsync(clientId: "doomed");
        using (var scope = _f.Services.CreateScope())
            Assert.Equal(1, await scope.ServiceProvider.GetRequiredService<GrantService>().DeleteAppAsync("doomed", "test"));
        using var s2 = _f.Services.CreateScope();
        var db = s2.ServiceProvider.GetRequiredService<DoormanDbContext>();
        Assert.False(await db.Grants.AnyAsync(g => g.AppId == "doomed"));
        Assert.False(await db.AppRoles.AnyAsync(r => r.AppId == "doomed"));
        Assert.Equal(HttpStatusCode.Unauthorized, (await Refresh(c, refresh, "doomed")).StatusCode);
    }

    [Fact]
    public async Task A_role_in_use_cannot_be_deleted()
    {
        var (_, _, _, _) = await SignInAsync();
        using var scope = _f.Services.CreateScope();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            scope.ServiceProvider.GetRequiredService<GrantService>().DeleteRoleAsync("rapp", "EDITOR", "test"));
    }

    [Fact]
    public async Task Roles_and_grants_reject_unknown_apps_users_and_roles()
    {
        var (_, _, userId, _) = await SignInAsync();
        using var scope = _f.Services.CreateScope();
        var g = scope.ServiceProvider.GetRequiredService<GrantService>();
        await Assert.ThrowsAsync<InvalidOperationException>(() => g.CreateRoleAsync("nope", "X", "test"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => g.SetGrantAsync("nobody", "rapp", "EDITOR", "test"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => g.DeleteRoleAsync("rapp", "NOPE", "test"));
    }
}
