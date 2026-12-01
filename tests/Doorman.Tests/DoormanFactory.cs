using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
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
            c.AddInMemoryCollection(new Dictionary<string, string?> { ["Database:Path"] = DbPath, ["TrustFlyClientIp"] = "true", ["BaseUrl"] = "http://localhost",
                ["Oidc:SigningCertificate"] = NewCertificate(), ["Oidc:EncryptionCertificate"] = NewCertificate() }));
        builder.ConfigureServices(s =>
        {
            s.AddSingleton<TimeProvider>(Time);
            // The fake clock would fire the hourly prune mid-test against the shared SQLite file.
            s.RemoveAll<Microsoft.Extensions.Hosting.IHostedService>();
        });
    }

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
