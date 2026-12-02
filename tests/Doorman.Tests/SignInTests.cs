using System.Net;
using System.Text.RegularExpressions;
using Doorman.Audit;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Doorman.Tests;

public class SignInTests : IClassFixture<DoormanFactory>
{
    private const string Password = "correct horse battery";
    private readonly DoormanFactory _f;
    public SignInTests(DoormanFactory f) => _f = f;

    private HttpClient NewClient() =>
        _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    private async Task<string> AddUser(bool deactivated = false)
    {
        using var scope = _f.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>();
        var name = "u" + Guid.NewGuid().ToString("N")[..8];
        var r = await users.CreateAsync(new DoormanUser { UserName = name, IsDeactivated = deactivated }, Password);
        Assert.True(r.Succeeded);
        return name;
    }

    private static async Task<HttpResponseMessage> Post(HttpClient c, string url, Dictionary<string, string> form, string? formPage = null)
    {
        var page = await c.GetStringAsync(formPage ?? url);
        var token = Regex.Match(page, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        form["__RequestVerificationToken"] = token;
        return await c.PostAsync(url, new FormUrlEncodedContent(form));
    }

    private static Task<HttpResponseMessage> Login(HttpClient c, string user, string pw) =>
        Post(c, "/login", new() { ["Username"] = user, ["Password"] = pw });

    private async Task<HttpClient> SignedIn(string? user = null)
    {
        var c = NewClient();
        var r = await Login(c, user ?? await AddUser(), Password);
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        return c;
    }

    private async Task<T> Db<T>(Func<DoormanDbContext, Task<T>> q)
    {
        using var scope = _f.Services.CreateScope();
        return await q(scope.ServiceProvider.GetRequiredService<DoormanDbContext>());
    }

    private async Task<HttpStatusCode> HomeStatus(HttpClient c) => (await c.GetAsync("/")).StatusCode;

    [Fact]
    public async Task Anonymous_request_is_sent_to_login()
    {
        var r = await NewClient().GetAsync("/");
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        Assert.Contains("/login", r.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task Signed_in_user_stores_session_with_ip_and_browser()
    {
        var name = await AddUser();
        var c = NewClient();
        c.DefaultRequestHeaders.Add("Fly-Client-IP", "9.9.9.9");
        c.DefaultRequestHeaders.UserAgent.ParseAdd("TestBrowser/1.0");
        await Login(c, name, Password);
        Assert.Equal(HttpStatusCode.OK, await HomeStatus(c));
        var s = await Db(db => db.UserSessions.SingleAsync(x => x.UserId == db.Users.First(u => u.UserName == name).Id));
        Assert.Equal("9.9.9.9", s.Ip);
        Assert.Equal("TestBrowser/1.0", s.UserAgent);
    }

    [Fact]
    public async Task Wrong_password_and_unknown_user_give_the_same_page_and_audit_without_typed_name()
    {
        var name = await AddUser();
        var bad = await (await Login(NewClient(), name, "wrong password!!")).Content.ReadAsStringAsync();
        var unknown = await (await Login(NewClient(), "nobody-typed-this", "x")).Content.ReadAsStringAsync();
        Assert.Contains("falsch", bad);
        Assert.Equal(Regex.Replace(bad, "value=\"[^\"]*\"", ""), Regex.Replace(unknown, "value=\"[^\"]*\"", ""));
        var details = await Db(db => db.AuditEvents.Where(e => e.EventType == "login.failed" && e.UserId == null)
            .Select(e => e.Details).ToListAsync());
        Assert.All(details, d => Assert.DoesNotContain("nobody-typed-this", d));
        Assert.NotEmpty(details);
    }

    [Fact]
    public async Task Five_failures_lock_the_user_even_with_the_right_password()
    {
        var name = await AddUser();
        for (var i = 0; i < 5; i++) await Login(NewClient(), name, "wrong password!!");
        var c = NewClient();
        await Login(c, name, Password);
        Assert.Equal(HttpStatusCode.Redirect, await HomeStatus(c)); // still bounced to /login
        Assert.Contains("login.lockout", await Db(db => db.AuditEvents.Select(e => e.EventType).ToListAsync()));
    }

    [Fact]
    public async Task Deactivated_user_cannot_sign_in()
    {
        var c = NewClient();
        await Login(c, await AddUser(deactivated: true), Password);
        Assert.Equal(HttpStatusCode.Redirect, await HomeStatus(c));
    }

    [Fact]
    public async Task Inactivity_limit_ends_the_session()
    {
        var c = await SignedIn();
        _f.Time.Advance(TimeSpan.FromDays(13));
        Assert.Equal(HttpStatusCode.OK, await HomeStatus(c)); // refreshes last seen
        _f.Time.Advance(TimeSpan.FromDays(13));
        Assert.Equal(HttpStatusCode.OK, await HomeStatus(c)); // sliding: still alive
        _f.Time.Advance(TimeSpan.FromDays(14) + TimeSpan.FromMinutes(1));
        Assert.Equal(HttpStatusCode.Redirect, await HomeStatus(c));
    }

    [Fact]
    public async Task Thirty_day_maximum_ends_an_active_session()
    {
        var c = await SignedIn();
        for (var i = 0; i < 6; i++)
        {
            _f.Time.Advance(TimeSpan.FromDays(5) - TimeSpan.FromMinutes(1));
            Assert.Equal(HttpStatusCode.OK, await HomeStatus(c));
        }
        _f.Time.Advance(TimeSpan.FromDays(1)); // > 30 days since sign-in, never idle
        Assert.Equal(HttpStatusCode.Redirect, await HomeStatus(c));
    }

    [Fact]
    public async Task Server_side_maximum_age_ends_a_session_whose_cookie_is_still_valid()
    {
        var name = await AddUser();
        var c = await SignedIn(name);
        Assert.Equal(HttpStatusCode.OK, await HomeStatus(c));
        var created = _f.Time.GetUtcNow().UtcDateTime.AddDays(-31); // LastSeen stays fresh, so only MaxAge can reject
        await Db(async db => await db.UserSessions.Where(s => s.UserId == db.Users.First(u => u.UserName == name).Id)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.Created, created)));
        Assert.Equal(HttpStatusCode.Redirect, await HomeStatus(c));
    }

    [Theory]
    [InlineData("https://evil.example", "/")]
    [InlineData("//evil.example", "/")]
    [InlineData("/\\evil.example", "/")]
    [InlineData("/some/page", "/some/page")]
    public async Task Return_url_only_redirects_to_local_paths(string returnUrl, string expected)
    {
        var r = await Post(NewClient(), "/login",
            new() { ["Username"] = await AddUser(), ["Password"] = Password, ["ReturnUrl"] = returnUrl });
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        Assert.Equal(expected, r.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task Garbage_fly_client_ip_is_ignored()
    {
        var name = await AddUser();
        var c = NewClient();
        c.DefaultRequestHeaders.Add("Fly-Client-IP", new string('x', 500));
        await Login(c, name, Password);
        var s = await Db(db => db.UserSessions.SingleAsync(x => x.UserId == db.Users.First(u => u.UserName == name).Id));
        Assert.True(s.Ip is null || IPAddress.TryParse(s.Ip, out _));
    }

    [Fact]
    public async Task Signing_in_again_revokes_the_previous_session_but_a_wrong_password_does_not()
    {
        var name = await AddUser();
        var c = await SignedIn(name);
        await Login(c, name, "wrong password!!");
        Assert.Equal(HttpStatusCode.OK, await HomeStatus(c));
        await Login(c, name, Password);
        var sessions = await Db(db => db.UserSessions.Where(s => s.UserId == db.Users.First(u => u.UserName == name).Id)
            .OrderBy(s => s.Created).ToListAsync());
        Assert.Equal(2, sessions.Count);
        Assert.NotNull(sessions[0].RevokedAt);
        Assert.Null(sessions[1].RevokedAt);
        var revoked = await Db(db => db.AuditEvents.Where(e => e.EventType == "session.revoked" && e.UserId == sessions[0].UserId)
            .Select(e => e.Details).ToListAsync());
        Assert.Equal($"{{\"reason\":\"replaced\",\"by\":\"user\",\"actorId\":null,\"count\":1,\"sessionId\":\"{sessions[0].Id}\"}}", Assert.Single(revoked));
    }

    [Fact]
    public async Task Revoked_session_is_rejected()
    {
        var name = await AddUser();
        var c = await SignedIn(name);
        Assert.Equal(HttpStatusCode.OK, await HomeStatus(c));
        await Db(async db =>
        {
            var uid = (await db.Users.SingleAsync(u => u.UserName == name)).Id;
            await db.UserSessions.Where(s => s.UserId == uid).ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, _f.Time.GetUtcNow().UtcDateTime));
            return 0;
        });
        Assert.Equal(HttpStatusCode.Redirect, await HomeStatus(c));
    }

    [Fact]
    public async Task User_deactivated_after_sign_in_loses_the_session()
    {
        var name = await AddUser();
        var c = await SignedIn(name);
        Assert.Equal(HttpStatusCode.OK, await HomeStatus(c));
        await Db(async db => await db.Users.Where(u => u.UserName == name)
            .ExecuteUpdateAsync(u => u.SetProperty(x => x.IsDeactivated, true)));
        Assert.Equal(HttpStatusCode.Redirect, await HomeStatus(c));
    }

    [Fact]
    public async Task Last_seen_is_written_only_when_older_than_five_minutes()
    {
        var name = await AddUser();
        var c = await SignedIn(name);
        Task<DateTime> LastSeen() => Db(db => db.UserSessions.Where(s => s.UserId == db.Users.First(u => u.UserName == name).Id)
            .Select(s => s.LastSeen).SingleAsync());
        var t0 = await LastSeen();
        _f.Time.Advance(TimeSpan.FromMinutes(4));
        await HomeStatus(c);
        Assert.Equal(t0, await LastSeen());
        _f.Time.Advance(TimeSpan.FromMinutes(2));
        await HomeStatus(c);
        Assert.Equal(t0 + TimeSpan.FromMinutes(6), await LastSeen());
    }

    [Fact]
    public async Task Sign_out_revokes_the_session_and_is_audited()
    {
        var c = await SignedIn();
        var r = await Post(c, "/logout", new(), formPage: "/");
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, await HomeStatus(c));
        var events = await Db(db => db.AuditEvents.Select(e => new { e.EventType, e.Details }).ToListAsync());
        Assert.Contains(events, e => e.EventType == "sign-out");
        Assert.Contains(events, e => e.EventType == "session.revoked" && e.Details!.Contains("\"reason\":\"sign-out\""));
    }
}
