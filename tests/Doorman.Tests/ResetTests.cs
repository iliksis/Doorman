using System.Net;
using System.Text.RegularExpressions;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Doorman.Tests;

public class ResetTests : IClassFixture<DoormanFactory>
{
    private const string OldPassword = "correct horse battery";
    private const string NewPassword = "a brand new password";
    private readonly DoormanFactory _f;
    public ResetTests(DoormanFactory f) => _f = f;

    private HttpClient NewClient() =>
        _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    private async Task<string> AddUser()
    {
        using var scope = _f.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>();
        var name = "u" + Guid.NewGuid().ToString("N")[..8];
        Assert.True((await users.CreateAsync(new DoormanUser { UserName = name }, OldPassword)).Succeeded);
        return name;
    }

    private async Task<string> Link(string name)
    {
        using var scope = _f.Services.CreateScope();
        var user = (await scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>().FindByNameAsync(name))!;
        var link = await scope.ServiceProvider.GetRequiredService<ResetLinkService>().CreateAsync(user);
        return new Uri(link).PathAndQuery;
    }

    private static async Task<HttpResponseMessage> Post(HttpClient c, string url, Dictionary<string, string> form, string? formPage = null)
    {
        var page = await c.GetStringAsync(formPage ?? url);
        form["__RequestVerificationToken"] = Regex.Match(page, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        return await c.PostAsync(url, new FormUrlEncodedContent(form));
    }

    private static Task<HttpResponseMessage> Login(HttpClient c, string user, string pw) =>
        Post(c, "/login", new() { ["Username"] = user, ["Password"] = pw });

    private static async Task<HttpResponseMessage> UseLink(HttpClient c, string link, string pw)
    {
        var q = System.Web.HttpUtility.ParseQueryString(new Uri("http://x" + link).Query);
        return await Post(c, "/reset", new() { ["UserId"] = q["userId"]!, ["Token"] = q["token"]!, ["Password"] = pw }, link);
    }

    private async Task<T> Db<T>(Func<DoormanDbContext, Task<T>> q)
    {
        using var scope = _f.Services.CreateScope();
        return await q(scope.ServiceProvider.GetRequiredService<DoormanDbContext>());
    }

    private async Task<bool> CanLogin(string name, string pw)
    {
        var c = NewClient();
        await Login(c, name, pw);
        return (await c.GetAsync("/")).StatusCode == HttpStatusCode.OK;
    }

    [Fact]
    public async Task Link_works_once()
    {
        var name = await AddUser();
        var link = await Link(name);
        var first = await UseLink(NewClient(), link, NewPassword);
        Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);
        Assert.True(await CanLogin(name, NewPassword));

        var second = await UseLink(NewClient(), link, "yet another password");
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        Assert.Contains("abgelaufen", await second.Content.ReadAsStringAsync());
        Assert.False(await CanLogin(name, "yet another password"));
    }

    [Fact]
    public async Task Link_lifetime_is_24_hours()
    {
        Assert.Equal(TimeSpan.FromHours(24),
            _f.Services.GetRequiredService<IOptions<DataProtectionTokenProviderOptions>>().Value.TokenLifespan);
    }

    // Identity's token provider reads the real clock, not the fake one, so shrink the lifespan to see expiry enforced.
    [Fact]
    public async Task Expired_link_is_rejected()
    {
        using var shortLived = _f.WithWebHostBuilder(b => b.ConfigureServices(s =>
            s.Configure<DataProtectionTokenProviderOptions>(o => o.TokenLifespan = TimeSpan.FromSeconds(1))));
        var name = await AddUser();
        string link;
        using (var scope = shortLived.Services.CreateScope())
        {
            var user = (await scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>().FindByNameAsync(name))!;
            link = new Uri(await scope.ServiceProvider.GetRequiredService<ResetLinkService>().CreateAsync(user)).PathAndQuery;
        }
        await Task.Delay(2000);
        var c = shortLived.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var r = await UseLink(c, link, NewPassword);
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Contains("abgelaufen", await r.Content.ReadAsStringAsync());
        Assert.False(await CanLogin(name, NewPassword));
    }

    [Fact]
    public async Task Too_short_password_is_rejected_and_keeps_the_link_usable()
    {
        var name = await AddUser();
        var link = await Link(name);
        var r = await UseLink(NewClient(), link, "short");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Contains("12 Zeichen", await r.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.Redirect, (await UseLink(NewClient(), link, NewPassword)).StatusCode);
    }

    [Fact]
    public async Task Reset_ends_all_sessions_and_clears_the_lockout_and_is_audited()
    {
        var name = await AddUser();
        var signedIn = NewClient();
        await Login(signedIn, name, OldPassword);
        Assert.Equal(HttpStatusCode.OK, (await signedIn.GetAsync("/")).StatusCode);
        for (var i = 0; i < 5; i++) await Login(NewClient(), name, "wrong password!!");
        Assert.False(await CanLogin(name, OldPassword)); // locked

        var link = await Link(name);
        await UseLink(NewClient(), link, NewPassword);

        Assert.Equal(HttpStatusCode.Redirect, (await signedIn.GetAsync("/")).StatusCode);
        Assert.True(await CanLogin(name, NewPassword)); // lockout gone
        var events = await Db(db => db.AuditEvents.Where(e => e.UserId == db.Users.First(u => u.UserName == name).Id)
            .Select(e => e.EventType).ToListAsync());
        Assert.Contains("reset.link_created", events);
        Assert.Contains("reset.completed", events);
        Assert.Contains("session.revoked", events);
        Assert.True(await Db(db => db.AuditEvents.AnyAsync(e => e.EventType == "session.revoked"
            && e.UserId == db.Users.First(u => u.UserName == name).Id && e.Details!.Contains("\"reason\":\"password-reset\""))));
    }

    [Fact]
    public async Task Garbage_token_and_unknown_user_are_rejected()
    {
        var r = await Post(NewClient(), "/reset", new() { ["UserId"] = "nope", ["Token"] = "x", ["Password"] = NewPassword }, "/reset?userId=nope&token=x");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Contains("abgelaufen", await r.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Login_page_hints_at_the_admin()
    {
        Assert.Contains("Passwort vergessen? Wende dich an den Admin.", await NewClient().GetStringAsync("/login"));
    }

    private static async Task<(int Code, string Out)> RunCli(DoormanFactory f, params string[] args)
    {
        var w = new StringWriter();
        var code = await Cli.RunAsync(f.Services, args, w);
        return (code, w.ToString().Trim());
    }

    [Fact]
    public async Task Create_admin_makes_an_admin_and_prints_a_working_link()
    {
        var (code, link) = await RunCli(_f, "create-admin", "root1");
        Assert.Equal(0, code);
        var user = await Db(db => db.Users.SingleAsync(u => u.UserName == "root1"));
        Assert.True(user.IsAdmin);
        Assert.Equal(HttpStatusCode.Redirect, (await UseLink(NewClient(), new Uri(link).PathAndQuery, NewPassword)).StatusCode);
        Assert.True(await CanLogin("root1", NewPassword));
        var events = await Db(db => db.AuditEvents.Where(e => e.UserId == user.Id).Select(e => e.EventType).ToListAsync());
        Assert.Contains("cli.create_admin", events);
        Assert.Contains("reset.link_created", events);
    }

    [Fact]
    public async Task Create_admin_fails_for_an_existing_username()
    {
        var name = await AddUser();
        Assert.Equal(1, (await RunCli(_f, "create-admin", name)).Code);
    }

    [Fact]
    public async Task Reset_link_command_prints_a_link_for_an_existing_user_and_audits()
    {
        var name = await AddUser();
        var (code, link) = await RunCli(_f, "reset-link", name);
        Assert.Equal(0, code);
        Assert.Equal(HttpStatusCode.Redirect, (await UseLink(NewClient(), new Uri(link).PathAndQuery, NewPassword)).StatusCode);
        var user = await Db(db => db.Users.SingleAsync(u => u.UserName == name));
        // One event per action: the link, marked as written by the CLI.
        var events = await Db(db => db.AuditEvents.Where(e => e.UserId == user.Id && e.EventType != "reset.completed").Select(e => new { e.EventType, e.Details }).ToListAsync());
        var created = Assert.Single(events);
        Assert.Equal("reset.link_created", created.EventType);
        Assert.Equal("""{"source":"cli"}""", created.Details);
    }

    [Fact]
    public async Task Create_admin_without_BaseUrl_fails_and_creates_no_user()
    {
        using var noBaseUrl = _f.WithWebHostBuilder(b => b.ConfigureAppConfiguration((_, c) =>
            c.AddInMemoryCollection(new Dictionary<string, string?> { ["BaseUrl"] = "" })));
        var w = new StringWriter();
        Assert.Equal(1, await Cli.RunAsync(noBaseUrl.Services, ["create-admin", "nobase"], w));
        Assert.False(await Db(db => db.Users.AnyAsync(u => u.UserName == "nobase")));
    }

    [Fact]
    public async Task Deactivated_user_cannot_use_a_link_issued_earlier()
    {
        var name = await AddUser();
        var link = await Link(name);
        await Db(async db => await db.Users.Where(u => u.UserName == name)
            .ExecuteUpdateAsync(u => u.SetProperty(x => x.IsDeactivated, true)));
        var r = await UseLink(NewClient(), link, NewPassword);
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Contains("abgelaufen", await r.Content.ReadAsStringAsync());
        Assert.DoesNotContain("reset.completed", await Db(db => db.AuditEvents
            .Where(e => e.UserId == db.Users.First(u => u.UserName == name).Id).Select(e => e.EventType).ToListAsync()));
    }

    [Fact]
    public async Task Reset_link_command_fails_for_unknown_user_and_bad_usage()
    {
        Assert.Equal(1, (await RunCli(_f, "reset-link", "ghost")).Code);
        Assert.Equal(2, (await RunCli(_f, "reset-link")).Code);
    }
}
