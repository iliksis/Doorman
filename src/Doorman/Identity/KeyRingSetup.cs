using Microsoft.AspNetCore.DataProtection;

namespace Doorman.Identity;

public static class KeyRingSetup
{
    /// <summary>Stores the Data Protection key ring in SQLite, encrypted with the OIDC encryption certificate (spec §11).</summary>
    public static void AddDoormanKeyRing(this WebApplicationBuilder builder) =>
        // Eager (unlike the OIDC options): decryption needs the certificate registered on the real builder, and it must fail loudly when missing.
        builder.Services.AddDataProtection().PersistKeysToDbContext<Data.DoormanDbContext>()
            .ProtectKeysWithCertificate(OidcSetup.LoadCertificate(builder.Configuration, "Oidc:EncryptionCertificate"));
}
