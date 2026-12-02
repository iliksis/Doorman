using System.Net;
using Doorman.Audit;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;

namespace Doorman.Tests;

public class AuditTests : IClassFixture<DoormanFactory>
{
    private const string Password = "correct horse battery";
    private readonly DoormanFactory _f;
    public AuditTests(DoormanFactory f) => _f = f;

    private async Task<(HttpClient C, string UserId)> SignedInAs(bool admin)
    {
        var name = "u" + Guid.NewGuid().ToString("N")[..8];
        var user = new DoormanUser { UserName = name, IsAdmin = admin };
        using (var scope = _f.Services.CreateScope())
            Assert.True((await scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>().CreateAsync(user, Password)).Succeeded);
        var c = _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var page = await c.GetStringAsync("/login");
        var token = System.Text.RegularExpressions.Regex.Match(page, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;
        var r = await c.PostAsync("/login", new FormUrlEncodedContent(new Dictionary<string, string>
            { ["Username"] = name, ["Password"] = Password, ["__RequestVerificationToken"] = token }));
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        return (c, user.Id);
    }

    private async Task<HttpClient> SignedIn(bool admin) => (await SignedInAs(admin)).C;

    [Fact]
    public async Task Non_admin_gets_403_and_anonymous_is_sent_to_login()
    {
        Assert.Equal(HttpStatusCode.Forbidden, (await (await SignedIn(false)).GetAsync("/admin/audit")).StatusCode);
        var anon = _f.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        Assert.Equal(HttpStatusCode.Redirect, (await anon.GetAsync("/admin/audit")).StatusCode);
    }

    [Fact]
    public async Task Admin_can_filter_by_user_app_and_event_type()
    {
        var c = await SignedIn(true);
        using (var scope = _f.Services.CreateScope())
        {
            var w = scope.ServiceProvider.GetRequiredService<AuditWriter>();
            await w.WriteAsync("t.alpha", appId: "app-one");
            await w.WriteAsync("t.beta", appId: "app-two", userId: "ghost-user");
        }
        var all = await c.GetStringAsync("/admin/audit");
        Assert.Contains("t.alpha", all);
        Assert.Contains("t.beta", all);
        var byApp = await c.GetStringAsync("/admin/audit?app=app-one");
        Assert.Contains("t.alpha", byApp);
        Assert.DoesNotContain("t.beta", byApp);
        var byType = await c.GetStringAsync("/admin/audit?eventType=t.beta");
        Assert.DoesNotContain("t.alpha", byType);
        var byUser = await c.GetStringAsync("/admin/audit?user=ghost-user");
        Assert.Contains("t.beta", byUser);
        Assert.DoesNotContain("t.alpha", byUser);
    }

    [Fact]
    public async Task Account_page_renders_its_tabs()
    {
        var html = await (await SignedIn(false)).GetStringAsync("/account");
        Assert.DoesNotContain("@Active", html); // a Razor call inside an attribute once rendered as literal text
        Assert.DoesNotContain("@Pane", html);
        Assert.Contains("nav-link active", html);
        Assert.Contains("tab-pane fade active show", html);
    }

    [Fact]
    public async Task Admin_can_search_with_the_query_box()
    {
        var c = await SignedIn(true);
        using (var scope = _f.Services.CreateScope())
        {
            // The IP comes from the request; outside one, write the row directly.
            var db = scope.ServiceProvider.GetRequiredService<DoormanDbContext>();
            db.AuditEvents.Add(new AuditEvent { Timestamp = _f.Time.GetUtcNow().UtcDateTime, EventType = "q.gamma", AppId = "q-app-one", Ip = "10.9.8.7" });
            await db.SaveChangesAsync();
            await scope.ServiceProvider.GetRequiredService<AuditWriter>().WriteAsync("q.delta", appId: "q-app-two");
        }
        var byKey = await c.GetStringAsync("/admin/audit?q=app:q-app-one");
        Assert.Contains("q.gamma", byKey);
        Assert.DoesNotContain("q.delta", byKey);
        var byWords = await c.GetStringAsync("/admin/audit?q=q.delta+q-app-two");
        Assert.Contains("q.delta", byWords);
        Assert.DoesNotContain("q.gamma", byWords);
        var byIp = await c.GetStringAsync("/admin/audit?q=ip:10.9.8");
        Assert.Contains("q.gamma", byIp);
        Assert.DoesNotContain("q.delta", byIp);
    }

    [Fact]
    public async Task Hourly_prune_deletes_old_audit_events_and_ended_sessions()
    {
        var (_, uid) = await SignedInAs(false); // creates a live Session
        using var scope = _f.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DoormanDbContext>();
        var now = _f.Time.GetUtcNow().UtcDateTime;
        db.AuditEvents.AddRange(
            new AuditEvent { EventType = "prune.old", Timestamp = now.AddDays(-91) },
            new AuditEvent { EventType = "prune.new", Timestamp = now.AddDays(-89) });
        db.UserSessions.AddRange(
            new UserSession { Id = "revoked", UserId = uid, Created = now, LastSeen = now, RevokedAt = now },
            new UserSession { Id = "idle", UserId = uid, Created = now.AddDays(-20), LastSeen = now.AddDays(-15) },
            new UserSession { Id = "old", UserId = uid, Created = now.AddDays(-31), LastSeen = now },
            new UserSession { Id = "live", UserId = uid, Created = now, LastSeen = now },
            new UserSession { Id = "edge", UserId = uid, Created = now.AddDays(-30), LastSeen = now.AddDays(-14) }, // exactly at both limits: still live
            new UserSession { Id = "past-edge", UserId = uid, Created = now.AddDays(-30).AddSeconds(-1), LastSeen = now });
        await db.SaveChangesAsync();

        await new PruneService(_f.Services.GetRequiredService<IServiceScopeFactory>(), _f.Time, NullLogger<PruneService>.Instance).RunOnceAsync();

        var types = await db.AuditEvents.Select(e => e.EventType).ToListAsync();
        Assert.DoesNotContain("prune.old", types);
        Assert.Contains("prune.new", types);
        var ids = await db.UserSessions.Select(s => s.Id).ToListAsync();
        Assert.Equal(new[] { "edge", "live" }, ids.Where(i => i is "revoked" or "idle" or "old" or "live" or "edge" or "past-edge").Order());
    }

    [Fact]
    public async Task CountLive_skips_revoked_idle_and_too_old_sessions()
    {
        var (_, uid) = await SignedInAs(false);
        using var scope = _f.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DoormanDbContext>();
        var sessions = scope.ServiceProvider.GetRequiredService<SessionService>();
        var before = await sessions.CountLiveAsync();
        var now = _f.Time.GetUtcNow().UtcDateTime;
        db.UserSessions.AddRange(
            new UserSession { Id = "c-revoked", UserId = uid, Created = now, LastSeen = now, RevokedAt = now },
            new UserSession { Id = "c-idle", UserId = uid, Created = now.AddDays(-20), LastSeen = now.AddDays(-15) },
            new UserSession { Id = "c-old", UserId = uid, Created = now.AddDays(-31), LastSeen = now },
            new UserSession { Id = "c-live", UserId = uid, Created = now, LastSeen = now });
        await db.SaveChangesAsync();

        Assert.Equal(before + 1, await sessions.CountLiveAsync());
    }
}
