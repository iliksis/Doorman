using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Time.Testing;

namespace Doorman.Tests;

/// <summary>Runs Doorman against its own temporary SQLite file; use one per test class.</summary>
public sealed class DoormanFactory : WebApplicationFactory<Program>
{
    public DoormanFactory() : this(Path.Combine(Path.GetTempPath(), $"doorman-{Guid.NewGuid():N}.db")) { }
    internal DoormanFactory(string dbPath) => DbPath = dbPath;
    public string DbPath { get; }
    // Starts at the real time: the HTTP client drops cookies whose expiry is already past on the real clock.
    public FakeTimeProvider Time { get; } = new(DateTimeOffset.UtcNow);

    /// <summary>The password of every user <see cref="AddUserAsync"/> creates.</summary>
    public const string Password = "correct horse battery";

    /// <summary>A client that doesn't follow redirects, so tests see them.</summary>
    public HttpClient NewClient() => CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    /// <summary>Creates a user with a unique name and <see cref="Password"/>.</summary>
    public async Task<DoormanUser> AddUserAsync(bool isAdmin = false, bool deactivated = false)
    {
        var user = new DoormanUser { UserName = "u" + Guid.NewGuid().ToString("N")[..8], IsAdmin = isAdmin, IsDeactivated = deactivated };
        using var scope = Services.CreateScope();
        Assert.True((await scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>().CreateAsync(user, Password)).Succeeded);
        return user;
    }

    /// <summary>A new client signed in through the login form, as <paramref name="username"/> or a new user.</summary>
    public async Task<HttpClient> SignedInClientAsync(string? username = null)
    {
        username ??= (await AddUserAsync()).UserName!;
        var c = NewClient();
        Assert.Equal(System.Net.HttpStatusCode.Redirect, (await c.LoginAsync(username)).StatusCode);
        return c;
    }

    /// <summary>A new client signed in as a new user, an Admin when <paramref name="isAdmin"/>.</summary>
    public async Task<HttpClient> SignedInClientAsync(bool isAdmin) => await SignedInClientAsync((await AddUserAsync(isAdmin)).UserName);

    /// <summary>Runs <paramref name="query"/> against a fresh DbContext.</summary>
    public async Task<T> Db<T>(Func<DoormanDbContext, Task<T>> query)
    {
        using var scope = Services.CreateScope();
        return await query(scope.ServiceProvider.GetRequiredService<DoormanDbContext>());
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.ConfigureAppConfiguration((_, c) =>
            c.AddInMemoryCollection(new Dictionary<string, string?> { ["Database:Path"] = DbPath, ["TrustFlyClientIp"] = "true", ["BaseUrl"] = "http://localhost",
                ["Oidc:SigningCertificate"] = NewCertificate(), ["Oidc:EncryptionCertificate"] = EncryptionCertificate }));
        builder.ConfigureServices(s =>
        {
            s.AddSingleton<TimeProvider>(Time);
            // The fake clock would fire the hourly prune mid-test against the shared SQLite file.
            s.RemoveAll<Microsoft.Extensions.Hosting.IHostedService>();
        });
    }

    // Shared and exported as an environment variable: the key ring reads its certificate while the builder is created, before the factory's in-memory config applies.
    private static readonly string EncryptionCertificate = NewCertificate();
    static DoormanFactory() => Environment.SetEnvironmentVariable("Oidc__EncryptionCertificate", EncryptionCertificate);

    private static string NewCertificate()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var req = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=doorman-test", rsa,
            System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        return Convert.ToBase64String(cert.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx));
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        foreach (var f in Directory.GetFiles(Path.GetTempPath(), Path.GetFileName(DbPath) + "*"))
            File.Delete(f);
    }
}
