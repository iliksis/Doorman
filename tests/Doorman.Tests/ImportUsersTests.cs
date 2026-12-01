using System.Text.Json;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;

namespace Doorman.Tests;

public class ImportUsersTests : IClassFixture<DoormanFactory>
{
    private readonly DoormanFactory _f;
    public ImportUsersTests(DoormanFactory f) => _f = f;

    private async Task<string> NewApp(params string[] roles)
    {
        var id = "app" + Guid.NewGuid().ToString("N")[..8];
        using var s = _f.Services.CreateScope();
        await s.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>()
            .CreateAsync(new OpenIddictApplicationDescriptor { ClientId = id });
        var db = s.ServiceProvider.GetRequiredService<DoormanDbContext>();
        db.AppRoles.AddRange(roles.Select(r => new AppRole { AppId = id, Name = r }));
        await db.SaveChangesAsync();
        return id;
    }

    private async Task<(int Code, string Out, string Dir)> Cli(string app, string json, bool dry = false)
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        var file = Path.Combine(dir, "export.json");
        await File.WriteAllTextAsync(file, json);
        using var s = _f.Services.CreateScope();
        var w = new StringWriter();
        var args = dry ? new[] { "import-users", app, file, "--dry-run" } : new[] { "import-users", app, file };
        return (await UserImport.RunCliAsync(s.ServiceProvider, args, w), w.ToString(), dir);
    }

    private static string Export(params (int Id, string User, string Role)[] u) =>
        JsonSerializer.Serialize(u.Select(x => new { id = x.Id, username = x.User, displayName = x.User + "!", role = x.Role }));

    private async Task<T> Db<T>(Func<DoormanDbContext, Task<T>> f)
    {
        using var s = _f.Services.CreateScope();
        return await f(s.ServiceProvider.GetRequiredService<DoormanDbContext>());
    }

    [Fact]
    public async Task Dry_run_reports_without_writing()
    {
        var app = await NewApp("member");
        var name = "dry" + Guid.NewGuid().ToString("N")[..6];
        var (code, output, dir) = await Cli(app, Export((1, name, "member")), dry: true);
        Assert.Equal(0, code);
        Assert.Contains("create", output);
        Assert.False(await Db(d => d.Users.AnyAsync(u => u.UserName == name)));
        Assert.False(await Db(d => d.AuditEvents.AnyAsync(e => e.EventType == "import-users" && e.AppId == app)));
        Assert.False(File.Exists(Path.Combine(dir, $"{app}-mapping.json")));
    }

    [Fact]
    public async Task Import_creates_passwordless_user_with_grant_link_mapping_and_audit()
    {
        var app = await NewApp("member", "admin");
        var name = "imp" + Guid.NewGuid().ToString("N")[..6];
        var (code, output, dir) = await Cli(app, Export((7, name, "admin")));
        Assert.Equal(0, code);
        Assert.Contains($"Reset link for {name}: ", output);
        var user = await Db(d => d.Users.SingleAsync(u => u.UserName == name));
        Assert.Null(user.PasswordHash);
        Assert.Equal("admin", (await Db(d => d.Grants.SingleAsync(g => g.UserId == user.Id && g.AppId == app))).Role);
        var map = JsonSerializer.Deserialize<Dictionary<string, string>>(await File.ReadAllTextAsync(Path.Combine(dir, $"{app}-mapping.json")))!;
        Assert.Equal(user.Id, map["7"]);
        Assert.True(await Db(d => d.AuditEvents.AnyAsync(e => e.EventType == "import-users" && e.AppId == app)));
    }

    [Fact]
    public async Task Second_app_merges_into_existing_user()
    {
        var a = await NewApp("member");
        var b = await NewApp("viewer");
        var name = "mrg" + Guid.NewGuid().ToString("N")[..6];
        await Cli(a, Export((1, name, "member")));
        var (code, output, _) = await Cli(b, Export((99, name.ToUpperInvariant(), "viewer")));
        Assert.Equal(0, code);
        Assert.Contains("merge", output);
        Assert.Equal(1, await Db(d => d.Users.CountAsync(u => u.UserName == name)));
        var id = (await Db(d => d.Users.SingleAsync(u => u.UserName == name))).Id;
        Assert.Equal(2, await Db(d => d.Grants.CountAsync(g => g.UserId == id)));
    }

    [Fact]
    public async Task Conflicting_role_is_reported_and_left_unchanged()
    {
        var app = await NewApp("member", "admin");
        var name = "cfl" + Guid.NewGuid().ToString("N")[..6];
        await Cli(app, Export((1, name, "member")));
        var (code, output, dir) = await Cli(app, Export((1, name, "admin")));
        Assert.Equal(1, code);
        Assert.Contains("conflict", output);
        var id = (await Db(d => d.Users.SingleAsync(u => u.UserName == name))).Id;
        Assert.Equal("member", (await Db(d => d.Grants.SingleAsync(g => g.UserId == id && g.AppId == app))).Role);
        Assert.Equal("{}", (await File.ReadAllTextAsync(Path.Combine(dir, $"{app}-mapping.json"))).Replace(" ", "").Replace("\n", "").Replace("\r", ""));
    }

    [Fact]
    public async Task Repeated_run_changes_nothing_and_keeps_the_mapping()
    {
        var app = await NewApp("member");
        var name = "rep" + Guid.NewGuid().ToString("N")[..6];
        var json = Export((3, name, "member"));
        await Cli(app, json);
        var grants = await Db(d => d.Grants.CountAsync());
        var (code, output, dir) = await Cli(app, json);
        Assert.Equal(0, code);
        Assert.Contains("unchanged", output);
        Assert.Equal(grants, await Db(d => d.Grants.CountAsync()));
        var user = await Db(d => d.Users.SingleAsync(u => u.UserName == name));
        Assert.Contains(user.Id, await File.ReadAllTextAsync(Path.Combine(dir, $"{app}-mapping.json")));
        Assert.Contains("Reset link", output); // still has no password
    }

    [Fact]
    public async Task Bad_records_become_conflicts_instead_of_crashing_or_half_importing()
    {
        var app = await NewApp("member");
        var ok = "ok" + Guid.NewGuid().ToString("N")[..6];
        var dead = "dead" + Guid.NewGuid().ToString("N")[..6];
        using (var s = _f.Services.CreateScope())
            Assert.True((await s.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>()
                .CreateAsync(new DoormanUser { UserName = dead, IsDeactivated = true })).Succeeded);
        var json = $$"""
            [null, {"username":"x","role":"member"}, {"id":1,"username":"Jürgen K","role":"member"},
             {"id":2,"username":"{{dead}}","role":"member"}, {"id":3,"username":"{{ok}}","role":"member"},
             {"id":3,"username":"other","role":"member"}]
            """;
        foreach (var dry in new[] { true, false })
        {
            var (code, output, _) = await Cli(app, json, dry);
            Assert.Equal(1, code);
            Assert.Equal(5, output.Split("conflict").Length - 1);
        }
        Assert.True(await Db(d => d.Users.AnyAsync(u => u.UserName == ok)));
        Assert.False(await Db(d => d.Users.AnyAsync(u => u.UserName == "Jürgen K")));
        Assert.Equal(1, await Db(d => d.Grants.CountAsync(g => g.AppId == app)));
    }

    [Fact]
    public async Task Non_array_export_fails_with_a_clear_message()
    {
        var app = await NewApp("member");
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => Cli(app, "{}"));
        Assert.Contains("JSON array", ex.Message);
    }
}
