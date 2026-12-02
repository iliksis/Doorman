using System.Net;
using System.Text.RegularExpressions;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Doorman.Tests;

public class AdminUsersTests : IClassFixture<DoormanFactory>
{
    private readonly DoormanFactory _f;
    public AdminUsersTests(DoormanFactory f) => _f = f;

    /// <summary>Posts a handler of /admin/users or /admin/users/{id}, fetching the antiforgery token from the page itself.</summary>
    private async Task<HttpResponseMessage> Post(HttpClient c, string page, string handler, Dictionary<string, string> form)
    {
        return await c.PostFormAsync($"{page}?handler={handler}", form, page);
    }

    private Task<bool> Audited(string type, string userId) => _f.Db(d => d.AuditEvents.AnyAsync(e => e.EventType == type && e.UserId == userId));

    /// <summary>Makes every other Admin a plain user, so the caller's Admin is the last one.</summary>
    private async Task DemoteOthers(string keepId)
    {
        using var scope = _f.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<DoormanDbContext>().Users.Where(u => u.Id != keepId && u.IsAdmin)
            .ExecuteUpdateAsync(s => s.SetProperty(u => u.IsAdmin, false));
    }

    [Fact]
    public async Task Non_admin_gets_403()
    {
        var c = await _f.SignedInClientAsync();
        Assert.Equal(HttpStatusCode.Forbidden, (await c.GetAsync("/admin/users")).StatusCode);
    }

    [Fact]
    public async Task Admin_lists_users_and_deactivates_and_reactivates()
    {
        var admin = await _f.AddUserAsync(isAdmin: true);
        var other = await _f.AddUserAsync();
        var c = await _f.SignedInClientAsync(admin.UserName);
        var name = other.UserName!;
        Assert.Contains(name, await c.GetStringAsync("/admin/users"));

        await Post(c, "/admin/users", "Deactivate", new() { ["id"] = other.Id, ["deactivated"] = "true" });
        Assert.True(await _f.Db(async d => (await d.Users.FindAsync(other.Id))!.IsDeactivated));
        Assert.True(await Audited("user.deactivated", other.Id));

        await Post(c, "/admin/users", "Deactivate", new() { ["id"] = other.Id, ["deactivated"] = "false" });
        Assert.False(await _f.Db(async d => (await d.Users.FindAsync(other.Id))!.IsDeactivated));
        Assert.True(await Audited("user.reactivated", other.Id));
    }

    [Fact]
    public async Task Deactivating_a_user_ends_their_Sessions()
    {
        var admin = await _f.AddUserAsync(isAdmin: true);
        var other = await _f.AddUserAsync();
        var theirs = await _f.SignedInClientAsync(other.UserName);
        Assert.Equal(HttpStatusCode.OK, (await theirs.GetAsync("/account")).StatusCode);
        await Post(await _f.SignedInClientAsync(admin.UserName), "/admin/users", "Deactivate", new() { ["id"] = other.Id, ["deactivated"] = "true" });
        Assert.NotEqual(HttpStatusCode.OK, (await theirs.GetAsync("/account")).StatusCode);
    }

    [Fact]
    public async Task Admin_changes_IsAdmin()
    {
        var admin = await _f.AddUserAsync(isAdmin: true);
        var other = await _f.AddUserAsync();
        var c = await _f.SignedInClientAsync(admin.UserName);
        c.DefaultRequestHeaders.Add("Fly-Client-IP", "203.0.113.9"); // TrustFlyClientIp is on in the test host
        await Post(c, "/admin/users", "Admin", new() { ["id"] = other.Id, ["isAdmin"] = "true" });
        Assert.True(await _f.Db(async d => (await d.Users.FindAsync(other.Id))!.IsAdmin));
        await Post(c, "/admin/users", "Admin", new() { ["id"] = other.Id, ["isAdmin"] = "false" });
        Assert.False(await _f.Db(async d => (await d.Users.FindAsync(other.Id))!.IsAdmin));
        // The acting Admin and the IP come from the request, not from the caller.
        var last = await _f.Db(d => d.AuditEvents.Where(e => e.EventType == "user.admin_changed" && e.UserId == other.Id).OrderBy(e => e.Id).LastAsync());
        Assert.Equal("203.0.113.9", last.Ip);
        Assert.Equal($"{{\"isAdmin\":false,\"actorId\":\"{admin.Id}\"}}", last.Details);
    }

    [Fact]
    public async Task Last_admin_cannot_lose_IsAdmin_or_be_deactivated()
    {
        var admin = await _f.AddUserAsync(isAdmin: true);
        var c = await _f.SignedInClientAsync(admin.UserName);
        await DemoteOthers(admin.Id);

        await Post(c, "/admin/users", "Admin", new() { ["id"] = admin.Id, ["isAdmin"] = "false" });
        await Post(c, "/admin/users", "Deactivate", new() { ["id"] = admin.Id, ["deactivated"] = "true" });
        var u = await _f.Db(async d => await d.Users.AsNoTracking().FirstAsync(x => x.Id == admin.Id));
        Assert.True(u.IsAdmin);
        Assert.False(u.IsDeactivated);
        Assert.Contains("last Admin", await c.GetStringAsync("/admin/users"));
        Assert.False(await Audited("user.deactivated", admin.Id));
    }

    [Fact]
    public async Task Admin_can_be_demoted_while_another_Admin_remains()
    {
        var a = await _f.AddUserAsync(isAdmin: true);
        var b = await _f.AddUserAsync(isAdmin: true);
        var c = await _f.SignedInClientAsync(a.UserName);
        await Post(c, "/admin/users", "Admin", new() { ["id"] = b.Id, ["isAdmin"] = "false" });
        Assert.False(await _f.Db(async d => (await d.Users.FindAsync(b.Id))!.IsAdmin));
    }

    [Fact]
    public async Task Admin_gives_changes_and_removes_a_Grant()
    {
        var admin = await _f.AddUserAsync(isAdmin: true);
        var other = await _f.AddUserAsync();
        var app = "app" + Guid.NewGuid().ToString("N")[..6];
        await _f.Db(async d =>
        {
            d.AppRoles.AddRange(new AppRole { AppId = app, Name = "viewer" }, new AppRole { AppId = app, Name = "editor" });
            return await d.SaveChangesAsync();
        });
        var c = await _f.SignedInClientAsync(admin.UserName);
        var page = $"/admin/users/{other.Id}";

        await Post(c, page, "Grant", new() { ["appId"] = app, ["role"] = "viewer" });
        Assert.Equal("viewer", (await _f.Db(d => d.Grants.SingleAsync(g => g.UserId == other.Id && g.AppId == app))).Role);
        Assert.True(await Audited("grant.added", other.Id));

        await Post(c, page, "Grant", new() { ["appId"] = app, ["role"] = "editor" });
        Assert.Equal("editor", (await _f.Db(d => d.Grants.SingleAsync(g => g.UserId == other.Id && g.AppId == app))).Role);
        Assert.True(await Audited("grant.changed", other.Id));

        await Post(c, page, "RemoveGrant", new() { ["appId"] = app });
        Assert.False(await _f.Db(d => d.Grants.AnyAsync(g => g.UserId == other.Id && g.AppId == app)));
        Assert.True(await Audited("grant.removed", other.Id));
    }

    [Fact]
    public async Task Reset_link_is_shown_once_and_works()
    {
        var admin = await _f.AddUserAsync(isAdmin: true);
        var other = await _f.AddUserAsync();
        var c = await _f.SignedInClientAsync(admin.UserName);
        var page = $"/admin/users/{other.Id}";

        var r = await Post(c, page, "ResetLink", new());
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        var link = Regex.Match(await r.Content.ReadAsStringAsync(), "id=\"reset-link\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        Assert.StartsWith("http://localhost/reset?userId=", System.Net.WebUtility.HtmlDecode(link));
        Assert.DoesNotContain("reset?userId", await c.GetStringAsync(page));
        Assert.True(await Audited("reset.link_created", other.Id));

        // The link works on the reset page.
        var anon = _f.NewClient();
        var path = new Uri(System.Net.WebUtility.HtmlDecode(link)).PathAndQuery;
        var done = await anon.PostFormAsync(path, new() { ["Password"] = "another correct horse" });
        Assert.Equal(HttpStatusCode.Redirect, done.StatusCode);
    }

    [Fact]
    public async Task Admin_revokes_a_users_Sessions()
    {
        var admin = await _f.AddUserAsync(isAdmin: true);
        var other = await _f.AddUserAsync();
        var theirs = await _f.SignedInClientAsync(other.UserName);
        Assert.Equal(HttpStatusCode.OK, (await theirs.GetAsync("/account")).StatusCode);
        var c = await _f.SignedInClientAsync(admin.UserName);

        await Post(c, $"/admin/users/{other.Id}", "RevokeSessions", new());
        Assert.NotEqual(HttpStatusCode.OK, (await theirs.GetAsync("/account")).StatusCode);
        var details = await _f.Db(d => d.AuditEvents.Where(e => e.EventType == "session.revoked" && e.UserId == other.Id).Select(e => e.Details).ToListAsync());
        Assert.Equal($"{{\"reason\":\"revoked-by-admin\",\"by\":\"admin\",\"count\":1,\"sessionId\":null,\"actorId\":\"{admin.Id}\"}}", Assert.Single(details));
    }
}
