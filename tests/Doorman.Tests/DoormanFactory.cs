using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;

namespace Doorman.Tests;

/// <summary>Runs Doorman against its own temporary SQLite file; use one per test class.</summary>
public sealed class DoormanFactory : WebApplicationFactory<Program>
{
    public string DbPath { get; } = Path.Combine(Path.GetTempPath(), $"doorman-{Guid.NewGuid():N}.db");
    // Starts at the real time: the HTTP client drops cookies whose expiry is already past on the real clock.
    public FakeTimeProvider Time { get; } = new(DateTimeOffset.UtcNow);

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.ConfigureAppConfiguration((_, c) =>
            c.AddInMemoryCollection(new Dictionary<string, string?> { ["Database:Path"] = DbPath, ["TrustFlyClientIp"] = "true", ["BaseUrl"] = "http://localhost" }));
        builder.ConfigureServices(s => s.AddSingleton<TimeProvider>(Time));
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        foreach (var f in Directory.GetFiles(Path.GetTempPath(), Path.GetFileName(DbPath) + "*"))
            File.Delete(f);
    }
}
