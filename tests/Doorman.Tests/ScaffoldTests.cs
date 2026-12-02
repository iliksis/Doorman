using Microsoft.AspNetCore.DataProtection;
using Doorman.Audit;
using Doorman.Data;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Doorman.Tests;

public class ScaffoldTests : IClassFixture<DoormanFactory>
{
    private readonly DoormanFactory _factory;
    public ScaffoldTests(DoormanFactory factory) => _factory = factory;

    [Fact]
    public async Task Wal_is_active_and_migrations_ran()
    {
        _ = _factory.Server; // starts the host, which migrates
        await using var conn = new SqliteConnection($"Data Source={_factory.DbPath}");
        await conn.OpenAsync();
        var cmd = conn.CreateCommand();
        cmd.CommandText = "PRAGMA journal_mode;";
        Assert.Equal("wal", cmd.ExecuteScalar());
        cmd.CommandText = "SELECT count(*) FROM __EFMigrationsHistory;";
        Assert.True((long)cmd.ExecuteScalar()! > 0);
    }

    [Fact]
    public async Task Audit_event_round_trips()
    {
        using var scope = _factory.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<AuditWriter>()
            .WriteAsync("test.event", userId: "u1", details: new { a = 1 });

        var db = scope.ServiceProvider.GetRequiredService<DoormanDbContext>();
        var e = await db.AuditEvents.SingleAsync(x => x.EventType == "test.event");
        Assert.Equal(_factory.Time.GetUtcNow().UtcDateTime, e.Timestamp);
        Assert.Equal("u1", e.UserId);
        Assert.Equal("""{"a":1,"source":"system"}""", e.Details); // no request in this scope
    }

    [Fact]
    public async Task Key_ring_is_encrypted_at_rest_and_still_decrypts()
    {
        using var scope = _factory.Services.CreateScope();
        var protector = scope.ServiceProvider.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>().CreateProtector("t");
        var payload = Microsoft.AspNetCore.DataProtection.DataProtectionCommonExtensions.Protect(protector, "secret");

        var keys = await scope.ServiceProvider.GetRequiredService<DoormanDbContext>().DataProtectionKeys.Select(k => k.Xml).ToListAsync();
        Assert.NotEmpty(keys);
        Assert.All(keys, x => { Assert.Contains("EncryptedKey", x); Assert.DoesNotContain("masterKey", x); });
        Assert.Equal("secret", Microsoft.AspNetCore.DataProtection.DataProtectionCommonExtensions.Unprotect(protector, payload));
    }

    [Fact]
    public void Key_ring_survives_a_restart()
    {
        using var first = new DoormanFactory();
        var payload = Protect(first, "secret");
        // A second host on the same DB must load the stored (encrypted) key instead of minting a new one.
        using var second = new DoormanFactory(first.DbPath);
        Assert.Equal("secret", Unprotect(second, payload));

        static string Protect(DoormanFactory f, string v) => f.Services.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>()
            .CreateProtector("t").Protect(v);
        static string Unprotect(DoormanFactory f, string v) => f.Services.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>()
            .CreateProtector("t").Unprotect(v);
    }
}
