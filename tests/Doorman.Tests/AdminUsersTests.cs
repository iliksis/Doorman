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
    private const string Password = "correct horse battery";
    private readonly DoormanFactory _f;
    public AdminUsersTests(DoormanFactory f) => _f = f;

    private static string Token(string html) =>
        Regex.Match(html, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;

    private async Task<string> NewUser(bool admin)
    {
        var user = new DoormanUser { UserName = "u" + Guid.NewGuid().ToString("N")[..8], IsAdmin = admin };
        using var scope = _f.Services.CreateScope();
        Assert.True((await scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>().CreateAsync(user, Password)).Succeeded);
        return user.Id;
    }

    private async Task<HttpClient> SignIn(string userId)
    {
        string name;
        using (var scope = _f.Services.CreateScope())
            name = (await scope.ServiceProvider.GetRequiredService<DoormanDbContext>().Users.FindAsync(userId))!.UserName!;
        var c = _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var r = await c.PostAsync("/login", new FormUrlEncodedContent(new Dictionary<string, string>
            { ["Username"] = name, ["Password"] = Password, ["__RequestVerificationToken"] = Token(await c.GetStringAsync("/login")) }));
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        return c;
    }

    /// <summary>Posts a handler of /admin/users or /admin/users/{id}, fetching the antiforgery token from the page itself.</summary>
    private async Task<HttpResponseMessage> Post(HttpClient c, string page, string handler, Dictionary<string, string> form)
    {
        form["__RequestVerificationToken"] = Token(await c.GetStringAsync(page));
        return await c.PostAsync($"{page}?handler={handler}", new FormUrlEncodedContent(form));
    }

    private async Task<T> Db<T>(Func<DoormanDbContext, Task<T>> f)
    {
        using var scope = _f.Services.CreateScope();
        return await f(scope.ServiceProvider.GetRequiredService<DoormanDbContext>());
    }

    private Task<bool> Audited(string type, string userId) => Db(d => d.AuditEvents.AnyAsync(e => e.EventType == type && e.UserId == userId));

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
        var c = await SignIn(await NewUser(false));
        Assert.Equal(HttpStatusCode.Forbidden, (await c.GetAsync("/admin/users")).StatusCode);
    }

    [Fact]
    public async Task Admin_lists_users_and_deactivates_and_reactivates()
    {
        var admin = await NewUser(true);
        var other = await NewUser(false);
        var c = await SignIn(admin);
        var name = await Db(async d => (await d.Users.FindAsync(other))!.UserName!);
        Assert.Contains(name, await c.GetStringAsync("/admin/users"));

        await Post(c, "/admin/users", "Deactivate", new() { ["id"] = other, ["deactivated"] = "true" });
        Assert.True(await Db(async d => (await d.Users.FindAsync(other))!.IsDeactivated));
        Assert.True(await Audited("user.deactivated", other));

        await Post(c, "/admin/users", "Deactivate", new() { ["id"] = other, ["deactivated"] = "false" });
        Assert.False(await Db(async d => (await d.Users.FindAsync(other))!.IsDeactivated));
        Assert.True(await Audited("user.reactivated", other));
    }

    [Fact]
    public async Task Deactivating_a_user_ends_their_Sessions()
    {
        var admin = await NewUser(true);
        var other = await NewUser(false);
        var theirs = await SignIn(other);
        Assert.Equal(HttpStatusCode.OK, (await theirs.GetAsync("/account")).StatusCode);
        await Post(await SignIn(admin), "/admin/users", "Deactivate", new() { ["id"] = other, ["deactivated"] = "true" });
        Assert.NotEqual(HttpStatusCode.OK, (await theirs.GetAsync("/account")).StatusCode);
    }

    [Fact]
    public async Task Admin_changes_IsAdmin()
    {
        var admin = await NewUser(true);
        var other = await NewUser(false);
        var c = await SignIn(admin);
        c.DefaultRequestHeaders.Add("Fly-Client-IP", "203.0.113.9"); // TrustFlyClientIp is on in the test host
        await Post(c, "/admin/users", "Admin", new() { ["id"] = other, ["isAdmin"] = "true" });
        Assert.True(await Db(async d => (await d.Users.FindAsync(other))!.IsAdmin));
        await Post(c, "/admin/users", "Admin", new() { ["id"] = other, ["isAdmin"] = "false" });
        Assert.False(await Db(async d => (await d.Users.FindAsync(other))!.IsAdmin));
        // The acting Admin and the IP come from the request, not from the caller.
        var last = await Db(d => d.AuditEvents.Where(e => e.EventType == "user.admin_changed" && e.UserId == other).OrderBy(e => e.Id).LastAsync());
        Assert.Equal("203.0.113.9", last.Ip);
        Assert.Equal($"{{\"isAdmin\":false,\"actorId\":\"{admin}\"}}", last.Details);
    }

    [Fact]
    public async Task Last_admin_cannot_lose_IsAdmin_or_be_deactivated()
    {
        var admin = await NewUser(true);
        var c = await SignIn(admin);
        await DemoteOthers(admin);

        await Post(c, "/admin/users", "Admin", new() { ["id"] = admin, ["isAdmin"] = "false" });
        await Post(c, "/admin/users", "Deactivate", new() { ["id"] = admin, ["deactivated"] = "true" });
        var u = await Db(async d => await d.Users.AsNoTracking().FirstAsync(x => x.Id == admin));
        Assert.True(u.IsAdmin);
        Assert.False(u.IsDeactivated);
        Assert.Contains("last Admin", await c.GetStringAsync("/admin/users"));
        Assert.False(await Audited("user.deactivated", admin));
    }

    [Fact]
    public async Task Admin_can_be_demoted_while_another_Admin_remains()
    {
        var a = await NewUser(true);
        var b = await NewUser(true);
        var c = await SignIn(a);
        await Post(c, "/admin/users", "Admin", new() { ["id"] = b, ["isAdmin"] = "false" });
        Assert.False(await Db(async d => (await d.Users.FindAsync(b))!.IsAdmin));
    }

    [Fact]
    public async Task Admin_gives_changes_and_removes_a_Grant()
    {
        var admin = await NewUser(true);
        var other = await NewUser(false);
        var app = "app" + Guid.NewGuid().ToString("N")[..6];
        await Db(async d =>
        {
            d.AppRoles.AddRange(new AppRole { AppId = app, Name = "viewer" }, new AppRole { AppId = app, Name = "editor" });
            return await d.SaveChangesAsync();
        });
        var c = await SignIn(admin);
        var page = $"/admin/users/{other}";

        await Post(c, page, "Grant", new() { ["appId"] = app, ["role"] = "viewer" });
        Assert.Equal("viewer", (await Db(d => d.Grants.SingleAsync(g => g.UserId == other && g.AppId == app))).Role);
        Assert.True(await Audited("grant.added", other));

        await Post(c, page, "Grant", new() { ["appId"] = app, ["role"] = "editor" });
        Assert.Equal("editor", (await Db(d => d.Grants.SingleAsync(g => g.UserId == other && g.AppId == app))).Role);
        Assert.True(await Audited("grant.changed", other));

        await Post(c, page, "RemoveGrant", new() { ["appId"] = app });
        Assert.False(await Db(d => d.Grants.AnyAsync(g => g.UserId == other && g.AppId == app)));
        Assert.True(await Audited("grant.removed", other));
    }

    [Fact]
    public async Task Reset_link_is_shown_once_and_works()
    {
        var admin = await NewUser(true);
        var other = await NewUser(false);
        var c = await SignIn(admin);
        var page = $"/admin/users/{other}";

        var r = await Post(c, page, "ResetLink", new());
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        var link = Regex.Match(await r.Content.ReadAsStringAsync(), "id=\"reset-link\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        Assert.StartsWith("http://localhost/reset?userId=", System.Net.WebUtility.HtmlDecode(link));
        Assert.DoesNotContain("reset?userId", await c.GetStringAsync(page));
        Assert.True(await Audited("reset.link_created", other));

        // The link works on the reset page.
        var anon = _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var path = new Uri(System.Net.WebUtility.HtmlDecode(link)).PathAndQuery;
        var done = await anon.PostAsync(path, new FormUrlEncodedContent(new Dictionary<string, string>
            { ["Password"] = "another correct horse", ["__RequestVerificationToken"] = Token(await anon.GetStringAsync(path)) }));
        Assert.Equal(HttpStatusCode.Redirect, done.StatusCode);
    }

    [Fact]
    public async Task Admin_revokes_a_users_Sessions()
    {
        var admin = await NewUser(true);
        var other = await NewUser(false);
        var theirs = await SignIn(other);
        Assert.Equal(HttpStatusCode.OK, (await theirs.GetAsync("/account")).StatusCode);
        var c = await SignIn(admin);

        await Post(c, $"/admin/users/{other}", "RevokeSessions", new());
        Assert.NotEqual(HttpStatusCode.OK, (await theirs.GetAsync("/account")).StatusCode);
        var details = await Db(d => d.AuditEvents.Where(e => e.EventType == "session.revoked" && e.UserId == other).Select(e => e.Details).ToListAsync());
        Assert.Equal($"{{\"reason\":\"revoked-by-admin\",\"by\":\"admin\",\"count\":1,\"sessionId\":null,\"actorId\":\"{admin}\"}}", Assert.Single(details));
    }
}
