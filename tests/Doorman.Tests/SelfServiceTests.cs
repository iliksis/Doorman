using System.Net;
using System.Text.RegularExpressions;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Doorman.Tests;

public class SelfServiceTests : IClassFixture<DoormanFactory>
{
    private const string Password = "correct horse battery";
    private readonly DoormanFactory _f;
    public SelfServiceTests(DoormanFactory f) => _f = f;

    private HttpClient NewClient() =>
        _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    private async Task<string> AddUser()
    {
        using var scope = _f.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>();
        var name = "u" + Guid.NewGuid().ToString("N")[..8];
        Assert.True((await users.CreateAsync(new DoormanUser { UserName = name }, Password)).Succeeded);
        return name;
    }

    private static async Task<HttpResponseMessage> Post(HttpClient c, string url, Dictionary<string, string> form, string formPage)
    {
        var page = await c.GetStringAsync(formPage);
        form["__RequestVerificationToken"] = Regex.Match(page, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        return await c.PostAsync(url, new FormUrlEncodedContent(form));
    }

    private async Task<HttpClient> SignIn(string name)
    {
        var c = NewClient();
        var r = await Post(c, "/login", new() { ["Username"] = name, ["Password"] = Password }, "/login");
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        return c;
    }

    /// <summary>Details of the user's <c>session.revoked</c> events.</summary>
    private async Task<List<string?>> Revocations(string name)
    {
        using var scope = _f.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DoormanDbContext>();
        return await db.AuditEvents.Where(e => e.EventType == "session.revoked" && e.UserId == db.Users.First(u => u.UserName == name).Id)
            .Select(e => e.Details).ToListAsync();
    }

    private static async Task<HttpStatusCode> Status(HttpClient c) => (await c.GetAsync("/account")).StatusCode;

    [Fact]
    public async Task Password_change_ends_other_sessions_but_not_the_current_one()
    {
        var name = await AddUser();
        var a = await SignIn(name);
        var b = await SignIn(name);
        var r = await Post(a, "/account?handler=Password",
            new() { ["CurrentPassword"] = Password, ["NewPassword"] = "another long password" }, "/account");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal(HttpStatusCode.OK, await Status(a));
        Assert.Equal(HttpStatusCode.Redirect, await Status(b));
        using var scope = _f.Services.CreateScope();
        Assert.Contains("password.changed",
            await scope.ServiceProvider.GetRequiredService<DoormanDbContext>().AuditEvents.Select(e => e.EventType).ToListAsync());
        Assert.Contains("\"reason\":\"password-changed\",\"by\":\"user\",\"actorId\":null,\"count\":1", Assert.Single(await Revocations(name)));
    }

    [Fact]
    public async Task Password_change_without_other_sessions_writes_no_revocation()
    {
        var name = await AddUser();
        var a = await SignIn(name);
        var r = await Post(a, "/account?handler=Password",
            new() { ["CurrentPassword"] = Password, ["NewPassword"] = "another long password" }, "/account");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Empty(await Revocations(name));
    }

    [Fact]
    public async Task Wrong_current_password_changes_nothing()
    {
        var name = await AddUser();
        var a = await SignIn(name);
        var b = await SignIn(name);
        var body = await (await Post(a, "/account?handler=Password",
            new() { ["CurrentPassword"] = "not the password!", ["NewPassword"] = "another long password" }, "/account")).Content.ReadAsStringAsync();
        Assert.Contains("text-danger", body);
        Assert.Equal(HttpStatusCode.OK, await Status(b));
    }

    [Fact]
    public async Task Revoking_a_session_takes_effect_on_its_next_request_and_only_for_own_sessions()
    {
        var name = await AddUser();
        var a = await SignIn(name);
        var b = await SignIn(name);
        var otherName = await AddUser();
        var other = await SignIn(otherName);
        string Ids(string html) => string.Join(",", Regex.Matches(html, "name=\"id\" value=\"([0-9a-f]+)\"").Select(m => m.Groups[1].Value));
        // b's list shows a (not itself) as revocable; revoke a from b.
        var sid = Ids(await b.GetStringAsync("/account"));
        Assert.NotEmpty(sid);
        // another user's session id is ignored
        string foreign;
        using (var sc = _f.Services.CreateScope())
        {
            var db = sc.ServiceProvider.GetRequiredService<DoormanDbContext>();
            var uid = await db.Users.Where(u => u.UserName == name).Select(u => u.Id).SingleAsync();
            foreign = await db.UserSessions.Where(x => x.UserId != uid).Select(x => x.Id).FirstAsync();
        }
        await Post(b, "/account?handler=Revoke", new() { ["id"] = foreign }, "/account");
        Assert.Equal(HttpStatusCode.OK, await Status(other));
        Assert.Empty(await Revocations(otherName));
        Assert.Empty(await Revocations(name));
        var r = await Post(b, "/account?handler=Revoke", new() { ["id"] = sid }, "/account");
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, await Status(a));
        Assert.Equal(HttpStatusCode.OK, await Status(b));
        Assert.Contains($"\"reason\":\"revoked-by-user\",\"by\":\"user\",\"actorId\":null,\"count\":1,\"sessionId\":\"{sid}\"", Assert.Single(await Revocations(name)));
    }

    [Fact]
    public async Task Repeated_wrong_current_password_locks_the_account()
    {
        var name = await AddUser();
        var a = await SignIn(name);
        for (var i = 0; i < 5; i++)
            await Post(a, "/account?handler=Password", new() { ["CurrentPassword"] = "wrong password!!", ["NewPassword"] = "another long password" }, "/account");
        var r = await Post(a, "/account?handler=Password", new() { ["CurrentPassword"] = Password, ["NewPassword"] = "another long password" }, "/account");
        Assert.Contains("gesperrt", await r.Content.ReadAsStringAsync());
    }
}
