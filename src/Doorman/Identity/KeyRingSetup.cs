using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;
using Microsoft.Extensions.Options;

namespace Doorman.Identity;

public static class KeyRingSetup
{
    /// <summary>Stores the Data Protection key ring in SQLite, encrypted with the OIDC encryption certificate (spec §11).</summary>
    public static void AddDoormanKeyRing(this WebApplicationBuilder builder)
    {
        builder.Services.AddDataProtection().PersistKeysToDbContext<Data.DoormanDbContext>();
        // Read lazily like the OIDC certificates, so test configuration is seen; the certificate comes from a throwaway container because the encryptor types are internal.
        builder.Services.AddOptions<KeyManagementOptions>().Configure<IConfiguration>((o, config) =>
        {
            var cert = OidcSetup.LoadCertificate(config, "Oidc:EncryptionCertificate");
            using var sp = new ServiceCollection().AddLogging().AddDataProtection().ProtectKeysWithCertificate(cert).Services.BuildServiceProvider();
            o.XmlEncryptor = sp.GetRequiredService<IOptions<KeyManagementOptions>>().Value.XmlEncryptor;
        });
        // The PFX is not in a certificate store, so decryption resolves the certificate from configuration instead.
        builder.Services.AddSingleton<ICertificateResolver>(sp =>
            new ConfigCertificateResolver(OidcSetup.LoadCertificate(sp.GetRequiredService<IConfiguration>(), "Oidc:EncryptionCertificate")));
    }

    private sealed class ConfigCertificateResolver(X509Certificate2 cert) : ICertificateResolver
    {
        public X509Certificate2? ResolveCertificate(string thumbprint) =>
            string.Equals(cert.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase) ? cert : null;
    }
}
