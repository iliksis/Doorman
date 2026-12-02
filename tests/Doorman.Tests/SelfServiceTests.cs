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
    private readonly DoormanFactory _f;
    public SelfServiceTests(DoormanFactory f) => _f = f;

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
        var name = (await _f.AddUserAsync()).UserName!;
        var a = await _f.SignedInClientAsync(name);
        var b = await _f.SignedInClientAsync(name);
        var r = await a.PostFormAsync("/account?handler=Password",
            new() { ["CurrentPassword"] = DoormanFactory.Password, ["NewPassword"] = "another long password" }, "/account");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal(HttpStatusCode.OK, await Status(a));
        Assert.Equal(HttpStatusCode.Redirect, await Status(b));
        using var scope = _f.Services.CreateScope();
        Assert.Contains("password.changed",
            await scope.ServiceProvider.GetRequiredService<DoormanDbContext>().AuditEvents.Select(e => e.EventType).ToListAsync());
        Assert.Contains("\"reason\":\"password-changed\",\"by\":\"user\",\"count\":1", Assert.Single(await Revocations(name)));
    }

    [Fact]
    public async Task Password_change_without_other_sessions_writes_no_revocation()
    {
        var name = (await _f.AddUserAsync()).UserName!;
        var a = await _f.SignedInClientAsync(name);
        var r = await a.PostFormAsync("/account?handler=Password",
            new() { ["CurrentPassword"] = DoormanFactory.Password, ["NewPassword"] = "another long password" }, "/account");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Empty(await Revocations(name));
    }

    [Fact]
    public async Task Wrong_current_password_changes_nothing()
    {
        var name = (await _f.AddUserAsync()).UserName!;
        var a = await _f.SignedInClientAsync(name);
        var b = await _f.SignedInClientAsync(name);
        var body = await (await a.PostFormAsync("/account?handler=Password",
            new() { ["CurrentPassword"] = "not the password!", ["NewPassword"] = "another long password" }, "/account")).Content.ReadAsStringAsync();
        Assert.Contains("text-danger", body);
        Assert.Equal(HttpStatusCode.OK, await Status(b));
    }

    [Fact]
    public async Task Revoking_a_session_takes_effect_on_its_next_request_and_only_for_own_sessions()
    {
        var name = (await _f.AddUserAsync()).UserName!;
        var a = await _f.SignedInClientAsync(name);
        var b = await _f.SignedInClientAsync(name);
        var otherName = (await _f.AddUserAsync()).UserName!;
        var other = await _f.SignedInClientAsync(otherName);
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
        await b.PostFormAsync("/account?handler=Revoke", new() { ["id"] = foreign }, "/account");
        Assert.Equal(HttpStatusCode.OK, await Status(other));
        Assert.Empty(await Revocations(otherName));
        Assert.Empty(await Revocations(name));
        var r = await b.PostFormAsync("/account?handler=Revoke", new() { ["id"] = sid }, "/account");
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, await Status(a));
        Assert.Equal(HttpStatusCode.OK, await Status(b));
        Assert.Contains($"\"reason\":\"revoked-by-user\",\"by\":\"user\",\"count\":1,\"sessionId\":\"{sid}\"", Assert.Single(await Revocations(name)));
    }

    [Fact]
    public async Task Repeated_wrong_current_password_locks_the_account()
    {
        var name = (await _f.AddUserAsync()).UserName!;
        var a = await _f.SignedInClientAsync(name);
        for (var i = 0; i < 5; i++)
            await a.PostFormAsync("/account?handler=Password", new() { ["CurrentPassword"] = "wrong password!!", ["NewPassword"] = "another long password" }, "/account");
        var r = await a.PostFormAsync("/account?handler=Password", new() { ["CurrentPassword"] = DoormanFactory.Password, ["NewPassword"] = "another long password" }, "/account");
        Assert.Contains("gesperrt", await r.Content.ReadAsStringAsync());
    }
}
