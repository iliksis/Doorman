using System.Net;
using System.Text.RegularExpressions;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Doorman.Tests;

public class InviteTests : IClassFixture<DoormanFactory>
{
    private const string Password = "correct horse battery";
    private readonly DoormanFactory _f;
    public InviteTests(DoormanFactory f) => _f = f;

    // A distinct client IP per client keeps the per-IP rate limit on /register (spec §8) out of these tests.
    private HttpClient NewClient()
    {
        var c = _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        c.DefaultRequestHeaders.Add("Fly-Client-IP", $"10.{Random.Shared.Next(256)}.{Random.Shared.Next(256)}.{Random.Shared.Next(1, 255)}");
        return c;
    }
    private static string Unique() => "u" + Guid.NewGuid().ToString("N")[..8];

    private static async Task<HttpResponseMessage> Post(HttpClient c, string url, Dictionary<string, string> form, string formPage)
    {
        var page = await c.GetStringAsync(formPage);
        form["__RequestVerificationToken"] = Regex.Match(page, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        return await c.PostAsync(url, new FormUrlEncodedContent(form));
    }

    private async Task<string> NewApp()
    {
        var app = "app-" + Unique();
        using var scope = _f.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DoormanDbContext>();
        db.AppRoles.AddRange(new AppRole { AppId = app, Name = "USER" }, new AppRole { AppId = app, Name = "ADMIN" });
        await db.SaveChangesAsync();
        return app;
    }

    private async Task<string> NewInvite(string app, string role = "USER", TimeSpan? lifetime = null)
    {
        using var scope = _f.Services.CreateScope();
        var code = await scope.ServiceProvider.GetRequiredService<InviteService>()
            .CreateAsync(new Dictionary<string, string> { [app] = role }, lifetime ?? TimeSpan.FromDays(7), "admin-id");
        _f.Time.Advance(TimeSpan.FromSeconds(1)); // distinct Created times, so "the latest Invite" is unambiguous
        return code;
    }

    private Task<HttpResponseMessage> Register(string code, string username, string password = Password) =>
        Post(NewClient(), $"/register?code={code}", new() { ["Code"] = code, ["Username"] = username, ["Password"] = password }, "/login"); // any form page: the antiforgery token isn't page-specific

    private async Task<T> Query<T>(Func<DoormanDbContext, Task<T>> q)
    {
        using var scope = _f.Services.CreateScope();
        return await q(scope.ServiceProvider.GetRequiredService<DoormanDbContext>());
    }

    [Fact]
    public async Task Registration_creates_the_user_with_the_invites_grants_and_marks_it_used()
    {
        var app = await NewApp();
        var code = await NewInvite(app, "ADMIN");
        var name = Unique();
        Assert.Equal(HttpStatusCode.Redirect, (await Register(code, name)).StatusCode);

        var (grant, used, events, hashOnly) = await Query(async db =>
        {
            var u = await db.Users.SingleAsync(x => x.UserName == name);
            var inv = await db.Invites.SingleAsync(i => i.UsedBy == u.Id);
            return (await db.Grants.SingleAsync(g => g.UserId == u.Id), inv.UsedAt,
                await db.AuditEvents.Select(e => e.EventType).ToListAsync(), inv.CodeHash == Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(code))));
        });
        Assert.Equal((app, "ADMIN"), (grant.AppId, grant.Role));
        Assert.NotNull(used);
        Assert.True(hashOnly);
        Assert.Contains("invite.created", events);
        Assert.Contains("invite.redeemed", events);

        // the new user can sign in
        Assert.Equal(HttpStatusCode.Redirect, (await Post(NewClient(), "/login", new() { ["Username"] = name, ["Password"] = Password }, "/login")).StatusCode);
    }

    [Fact]
    public async Task A_used_code_is_rejected()
    {
        var code = await NewInvite(await NewApp());
        await Register(code, Unique());
        var second = Unique();
        var r = await Register(code, second);
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Contains("text-danger", await r.Content.ReadAsStringAsync());
        Assert.False(await Query(db => db.Users.AnyAsync(u => u.UserName == second)));
    }

    [Fact]
    public async Task Expired_and_revoked_and_unknown_codes_are_rejected()
    {
        var app = await NewApp();
        var expired = await NewInvite(app, lifetime: TimeSpan.FromMinutes(1));
        var revoked = await NewInvite(app);
        using (var scope = _f.Services.CreateScope())
        {
            var id = await scope.ServiceProvider.GetRequiredService<DoormanDbContext>().Invites
                .OrderByDescending(i => i.Created).Select(i => i.Id).FirstAsync();
            await scope.ServiceProvider.GetRequiredService<InviteService>().RevokeAsync(id, "admin-id");
        }
        _f.Time.Advance(TimeSpan.FromMinutes(2));
        foreach (var code in new[] { expired, revoked, "not-a-code" })
        {
            var name = Unique();
            Assert.Contains("text-danger", await (await Register(code, name)).Content.ReadAsStringAsync());
            Assert.False(await Query(db => db.Users.AnyAsync(u => u.UserName == name)));
        }
        Assert.Contains("invite.revoked", await Query(db => db.AuditEvents.Select(e => e.EventType).ToListAsync()));
    }

    [Fact]
    public async Task A_failed_registration_leaves_nothing_written_and_the_invite_stays_usable()
    {
        var app = await NewApp();
        var code = await NewInvite(app);
        var taken = Unique();
        using (var scope = _f.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>().CreateAsync(new DoormanUser { UserName = taken }, Password);
        var grantsBefore = await Query(db => db.Grants.CountAsync());

        Assert.Contains("text-danger", await (await Register(code, taken)).Content.ReadAsStringAsync()); // name taken
        var weak = Unique();
        Assert.Contains("text-danger", await (await Register(code, weak, "short")).Content.ReadAsStringAsync());

        Assert.False(await Query(db => db.Users.AnyAsync(u => u.UserName == weak)));
        Assert.Equal(grantsBefore, await Query(db => db.Grants.CountAsync()));
        Assert.Equal(0, await Query(db => db.Invites.CountAsync(i => i.UsedAt != null && i.Grants.Any(g => g.AppId == app))));
        Assert.Equal(HttpStatusCode.Redirect, (await Register(code, Unique())).StatusCode);
    }

    [Fact]
    public async Task Admin_creates_lists_and_revokes_an_invite_and_the_link_works_once()
    {
        var app = await NewApp();
        var admin = Unique();
        using (var scope = _f.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>().CreateAsync(new DoormanUser { UserName = admin, IsAdmin = true }, Password);
        var c = NewClient();
        await Post(c, "/login", new() { ["Username"] = admin, ["Password"] = Password }, "/login");

        var created = await (await Post(c, "/admin/invites?handler=Create", new() { [$"Roles[{app}]"] = "USER", ["Days"] = "3" }, "/admin/invites")).Content.ReadAsStringAsync();
        var code = Regex.Match(created, "register\\?code=([\\w-]+)").Groups[1].Value;
        Assert.NotEmpty(code);
        Assert.DoesNotContain("register?code=", await c.GetStringAsync("/admin/invites")); // shown once
        Assert.Contains($"{app}: USER", await c.GetStringAsync("/admin/invites"));
        Assert.Equal(HttpStatusCode.Redirect, (await Register(code, Unique())).StatusCode);

        _f.Time.Advance(TimeSpan.FromSeconds(1));
        // revoke a second one
        var second = await NewInvite(app);
        var id = await Query(db => db.Invites.OrderByDescending(i => i.Created).Select(i => i.Id).FirstAsync());
        await Post(c, "/admin/invites?handler=Revoke", new() { ["id"] = id }, "/admin/invites");
        Assert.Contains("text-danger", await (await Register(second, Unique())).Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Non_admin_cannot_open_the_invite_page_and_an_open_invite_blocks_role_deletion()
    {
        var anon = NewClient();
        Assert.Equal(HttpStatusCode.Redirect, (await anon.GetAsync("/admin/invites")).StatusCode);

        var app = await NewApp();
        await NewInvite(app, "USER");
        using var scope = _f.Services.CreateScope();
        // GrantService.DeleteRoleAsync checks Invites before touching OpenIddict, so the real service is enough.
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            scope.ServiceProvider.GetRequiredService<GrantService>().DeleteRoleAsync(app, "USER", "admin-id"));
    }

    [Fact]
    public async Task Empty_fields_and_padded_codes_are_handled_without_a_server_error()
    {
        var code = await NewInvite(await NewApp());
        var name = Unique();
        var empty = await Register(code, name, "");
        Assert.Equal(HttpStatusCode.OK, empty.StatusCode);
        Assert.Contains("text-danger", await empty.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.OK, (await Register("", name)).StatusCode);
        Assert.False(await Query(db => db.Users.AnyAsync(u => u.UserName == name)));
        Assert.Equal(HttpStatusCode.Redirect, (await Register(code + " ", name)).StatusCode); // invite wasn't consumed by the failures
    }

    [Fact]
    public async Task An_invite_without_grants_is_refused()
    {
        using var scope = _f.Services.CreateScope();
        await Assert.ThrowsAsync<InvalidOperationException>(() => scope.ServiceProvider.GetRequiredService<InviteService>()
            .CreateAsync(new Dictionary<string, string>(), TimeSpan.FromDays(1), "admin-id"));
    }

    [Fact]
    public async Task Signed_in_non_admin_gets_403_on_the_invite_page()
    {
        var name = Unique();
        using (var scope = _f.Services.CreateScope())
            await scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>().CreateAsync(new DoormanUser { UserName = name }, Password);
        var c = NewClient();
        await Post(c, "/login", new() { ["Username"] = name, ["Password"] = Password }, "/login");
        Assert.Equal(HttpStatusCode.Forbidden, (await c.GetAsync("/admin/invites")).StatusCode);
    }

    [Fact]
    public async Task Deleting_an_app_removes_its_invite_grants()
    {
        var app = await NewApp();
        using var scope = _f.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<OpenIddict.Abstractions.IOpenIddictApplicationManager>()
            .CreateAsync(new OpenIddict.Abstractions.OpenIddictApplicationDescriptor { ClientId = app, ClientType = "public" });
        await NewInvite(app);
        await scope.ServiceProvider.GetRequiredService<GrantService>().DeleteAppAsync(app, "admin-id");
        Assert.False(await Query(db => db.InviteGrants.AnyAsync(g => g.AppId == app)));
    }
}
