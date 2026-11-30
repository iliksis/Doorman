# OpenIddict signing and encryption keys on Fly

Research for [#9](https://github.com/iliksis/Doorman/issues/9). Researched 2026-11-30 against OpenIddict 7.10.0 (`openiddict-core` at [`1cdcaaa`](https://github.com/openiddict/openiddict-core/tree/1cdcaaac753b5091311e74284d4a95b914e76b7a)), .NET 10, and the Fly.io docs.

Source links abbreviated below:

- **[Creds doc]**: https://documentation.openiddict.com/configuration/encryption-and-signing-credentials
- **[Formats doc]**: https://documentation.openiddict.com/configuration/token-formats
- **[Builder]**: https://github.com/openiddict/openiddict-core/blob/1cdcaaac753b5091311e74284d4a95b914e76b7a/src/OpenIddict.Server/OpenIddictServerBuilder.cs
- **[Config]**: https://github.com/openiddict/openiddict-core/blob/1cdcaaac753b5091311e74284d4a95b914e76b7a/src/OpenIddict.Server/OpenIddictServerConfiguration.cs
- **[Options]**: https://github.com/openiddict/openiddict-core/blob/1cdcaaac753b5091311e74284d4a95b914e76b7a/src/OpenIddict.Server/OpenIddictServerOptions.cs
- **[Protection]**: https://github.com/openiddict/openiddict-core/blob/1cdcaaac753b5091311e74284d4a95b914e76b7a/src/OpenIddict.Server/OpenIddictServerHandlers.Protection.cs
- **[Discovery]**: https://github.com/openiddict/openiddict-core/blob/1cdcaaac753b5091311e74284d4a95b914e76b7a/src/OpenIddict.Server/OpenIddictServerHandlers.Discovery.cs
- **[Fly secrets]**: https://docs.fly.io/apps/secrets

## TL;DR

- **Format:** generate two RSA certificates, one for signing and one for encryption. Export each as a PFX, base64 it, and store it as a Fly secret, e.g. `DOORMAN_SIGNING_CERT_1`. A 4096-bit RSA PFX is a few KB, which fits comfortably in an environment variable. Load it with `X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(env), password: null, X509KeyStorageFlags.EphemeralKeySet)` and pass it to `AddSigningCertificate(X509Certificate2)` / `AddEncryptionCertificate(X509Certificate2)`.
- **Prefer certificates over raw keys:** OpenIddict chooses the active key from certificate `NotBefore`/`NotAfter` dates. Raw `RsaSecurityKey`s carry no dates, so OpenIddict has nothing to choose by.
- **Rotation:** register several certificates. All of them are used to validate and decrypt, and all signing keys appear in JWKS. The one with the furthest `NotAfter` that is already valid signs and encrypts new tokens.
- **Least-effort rotation:** add the new certificate as an extra secret with `NotBefore` set a few days in the future. It is published in JWKS immediately but not used yet. Restart after `NotBefore`, then remove the old secret once the longest-lived token signed or encrypted with it has expired (default: refresh tokens, 14 days).

## 1. What OpenIddict needs

- At least one **encryption** credential and at least one **asymmetric signing** credential are required, or startup fails (`ID0085`, `ID0086`) [Config L405-413].
- By default **every** token the server issues is a JWT that is signed **and** encrypted, including authorization codes, refresh tokens, and access tokens. Only access-token encryption can be switched off (`DisableAccessTokenEncryption()`) [Formats doc] [Builder L1487-1493]. Identity tokens must be signed with an asymmetric key, because clients verify them via JWKS [Creds doc] [Protection L1517].
- The docs recommend **"two RSA certificates, distinct from the certificate(s) used for HTTPS"** for production, and show generating 4096-bit self-signed ones with `CertificateRequest` [Creds doc]. Self-signed is fine here; nobody chain-validates these certificates.
- Data Protection tokens (if `UseDataProtection()` is ever enabled) use the ASP.NET Core Data Protection key ring, not these credentials [Options L25-31, L43-49]. That key ring is a separate persistence problem.

## 2. Supplying the keys through Fly secrets

### How Fly delivers secrets

- Secrets are **environment variables** on every Machine: "An app's secrets are available as environment variables at runtime on every Machine belonging to that Fly App" [Fly secrets].
- `fly secrets set` **restarts** Machines. `--stage` only writes to the vault, and `fly secrets deploy` applies staged secrets later [Fly secrets]. With a single Machine, a restart means a short outage, but no token loss as long as the keys are unchanged.
- Fly can also write a secret to a **file** at boot via `[[files]]` in `fly.toml` with `secret_name` + `guest_path`, but the secret must then be base64-encoded, e.g. `fly secrets set SUPER_SECRET=$(cat file | base64)` [Fly secrets].

### Size limits

- **Fly documents no size limit** for a secret value. Community threads mention no hard limit, but they are not authoritative. Treat the limit as unknown and keep values small.
- The OS ceiling for one environment string on Linux is `MAX_ARG_STRLEN` = 32 pages = **128 KiB** (see [execve(2)](https://man7.org/linux/man-pages/man2/execve.2.html), "Limits on size of arguments and environment").
- Realistic sizes: an RSA-4096 PFX is about 2.5-4 KB, or about 3.5-5.5 KB once base64-encoded. An RSA-2048 PFX is roughly half that. That is far below either ceiling. (These sizes are estimates, not measured.)

### PFX vs PEM

| Option | How it loads | Notes |
|---|---|---|
| **Base64 PFX** (recommended) | `X509CertificateLoader.LoadPkcs12(bytes, password, flags)` then `AddSigningCertificate(cert)` | This is what OpenIddict's own `AddSigningCertificate(Stream, password)` overload does internally: it accepts **only PKCS#12** and throws `ID0454` "The format of the specified certificate is not supported" for anything else [Builder L804-820]. It is a single-line value with no newline issues in env vars. The password can be empty, because the secret store is the protection. |
| PEM cert + key | `X509Certificate2.CreateFromPem(certPem, keyPem)` then `AddSigningCertificate(cert)` | Works, but needs two values (or one combined value) and multi-line env vars, which shells and `fly secrets set` handle awkwardly. On Windows, a PEM-built cert's ephemeral key sometimes needs re-exporting. That is irrelevant on Linux, but it is another reason to prefer PFX. |
| Raw RSA key (PEM/JWK) | `RSA.ImportFromPem(...)` then `AddSigningKey(new RsaSecurityKey(rsa))` | Smallest value, but has **no validity dates**. OpenIddict cannot order raw keys among themselves ("none should be preferred to the other" [Config L103-125]), so with two raw keys the active one is whichever you register first. It also always ranks below any X.509 key. This makes rotation manual. |

- **Do not use** `new X509Certificate2(byte[])`. In .NET 9+ it is obsolete (SYSLIB0057), and `X509CertificateLoader.LoadPkcs12` replaces it ([SYSLIB0057](https://learn.microsoft.com/en-us/dotnet/fundamentals/syslib-diagnostics/syslib0057)).
- **Do not use** the thumbprint/store overloads `AddSigningCertificate(string thumbprint)`. They are `[UnsupportedOSPlatform("linux")]` [Builder L827-828]. The development-certificate helpers (`AddDevelopment*Certificate`) persist in the user store and are "not shared across instances" [Creds doc]. Avoid them on Fly too, because the root filesystem is reset on every restart [Fly secrets].
- **Key storage flags on Linux:** OpenIddict's own stream overloads default to `X509KeyStorageFlags.EphemeralKeySet` on every OS except macOS [Builder L395-399, L791-795]. This keeps the private key in memory, with nothing written to disk. Use the same flag.
- **Key usage:** if the certificate has a KeyUsage extension, the signing certificate must include `DigitalSignature` (`ID0070`) and the encryption certificate must include `KeyEncipherment` (`ID0060`). Both must have a private key (`ID0061`) [Builder L331-350, L727-747].

### Minimal loading sketch

```csharp
// Each env var holds one base64 PKCS#12 blob (no password). Several per kind = rollover.
static IEnumerable<X509Certificate2> Certs(IConfiguration cfg, string prefix) =>
    cfg.AsEnumerable()
       .Where(kv => kv.Key.StartsWith(prefix, StringComparison.Ordinal) && !string.IsNullOrEmpty(kv.Value))
       .Select(kv => X509CertificateLoader.LoadPkcs12(
           Convert.FromBase64String(kv.Value!), password: null, X509KeyStorageFlags.EphemeralKeySet));

services.AddOpenIddict().AddServer(o =>
{
    foreach (var c in Certs(cfg, "DOORMAN_SIGNING_CERT_"))    o.AddSigningCertificate(c);
    foreach (var c in Certs(cfg, "DOORMAN_ENCRYPTION_CERT_")) o.AddEncryptionCertificate(c);
});
```

Generating a PFX (one-off, on a dev machine):

```bash
openssl req -x509 -newkey rsa:4096 -nodes -subj "/CN=Doorman Signing" \
  -keyout k.pem -out c.pem -days 730 -not_before 20270101000000Z  # -not_before needs OpenSSL 3.4+
openssl pkcs12 -export -inkey k.pem -in c.pem -out signing.pfx -passout pass:
fly secrets set --stage DOORMAN_SIGNING_CERT_2="$(base64 -w0 signing.pfx)"
```

For a future `NotBefore` without OpenSSL 3.4, use .NET's `CertificateRequest.CreateSelfSigned(notBefore, notAfter)`, as in the [Creds doc] sample. For the encryption certificate, set KeyUsage to `keyEncipherment` (or omit KeyUsage entirely).

## 3. How rotation works inside OpenIddict

- **Multiple keys are supported by design.** "Multiple credentials can be added to support key rollover, but if X.509 keys are used, at least one of them must have a valid creation/expiration date" [Options L25-28, L43-46].
- **Ordering** is computed **once at startup** (a `PostConfigure` step) using the current time [Config L80-84]:
  1. Symmetric keys first. (Doorman should not use any: they cannot be published, and they can't sign identity tokens.)
  2. An X.509 key whose certificate is **not yet valid** (`NotBefore > now`) is never preferred.
  3. Among X.509 keys, the **furthest `NotAfter`** wins.
  4. X.509 keys beat raw asymmetric keys. Raw keys are unordered among themselves.
  [Config L103-125] [Creds doc]
- **Which key signs or encrypts:** `SigningCredentials[0]` (or the first asymmetric one, for identity tokens) and `EncryptionCredentials[0]` [Protection L1510-1520]. Because sorting happens only at startup, **a certificate that becomes valid later is only picked up after the next restart**.
- **Which keys validate and decrypt:** *all* registered keys. `TokenValidationParameters.IssuerSigningKeys` = every signing key, and `TokenDecryptionKeys` = every encryption key [Config L94-102]. Old tokens stay valid for as long as the old key stays registered.
- **JWKS publication:** the JWKS endpoint publishes **every** registered asymmetric signing key (RSA, ECDSA, ML-DSA), with public parameters only. Symmetric keys are skipped [Discovery L1182-1213]. Encryption keys are **not** published.
- **`kid`:** if not set, it defaults to the certificate's SHA-1 thumbprint (X.509), or to a value derived from the public key (RSA/ECDSA) [Config L86-92, L153-167]. This value is stable across restarts, so relying parties' JWKS caches keep matching.
- **Startup guard:** if *all* registered signing (or encryption) certificates are expired or not yet valid, startup fails with `ID0088`/`ID0087`: "To use key rollover, register both the new certificate and the old one" [Config L415-431]. An expired certificate that is still registered alongside a valid one is tolerated: it keeps validating old tokens and is still published in JWKS.

### Relying-party side (why to pre-publish)

- Clients that use Microsoft.IdentityModel's `ConfigurationManager` re-fetch discovery/JWKS every **12 h** (`DefaultAutomaticRefreshInterval`). An on-demand refresh, triggered when a token carries an unknown `kid`, is rate-limited to once per **5 min** (`DefaultRefreshInterval`) ([ConfigurationManager<T>](https://learn.microsoft.com/en-us/dotnet/api/microsoft.identitymodel.protocols.configurationmanager-1)). Most clients recover from an unknown `kid` on their own, but publishing the new key well before it signs anything (more than 12 h ahead) removes the risk for clients that only refresh on a schedule.

### Default token lifetimes (they bound how long an old key must stay)

From [Options L245-296]: authorization code 5 min, identity token 20 min, access token 1 h, **refresh token 14 days**.

- **Encryption key:** keep the old key until the longest-lived token encrypted with it is gone. Refresh tokens are encrypted, so that is **14 days** by default. Removing the key earlier makes outstanding refresh tokens undecryptable, which signs those users out of the relying party.
- **Signing key:** keep it for the same window. Refresh tokens are also signed and are validated against `IssuerSigningKeys`. The JWKS-facing tokens, identity and access tokens, only need about 1 h.

## 4. Least-effort rotation procedure (single Fly Machine)

Rotate signing and encryption together, with the same steps for each kind:

1. **Generate** a new certificate with `NotBefore` = now + about 2 days and `NotAfter` = `NotBefore` + about 2 years.
2. **Add** it as a *new* secret alongside the old one (`DOORMAN_SIGNING_CERT_2`, `DOORMAN_ENCRYPTION_CERT_2`): `fly secrets set ...`. This restarts the Machine. The new key is now **published in JWKS but not used**, because it is not yet valid.
3. **After `NotBefore` passes**, restart once (`fly machine restart`, or any deploy). Startup sorting now prefers the new certificate (valid, later `NotAfter`), so new tokens are signed and encrypted with it. Old tokens still validate and decrypt.
4. **After the longest token lifetime** (14 days by default, counted from step 3), `fly secrets unset DOORMAN_SIGNING_CERT_1 DOORMAN_ENCRYPTION_CERT_1`.

The procedure needs no code change and three restarts, and it invalidates no live token. Step 1 is optional: skipping the future `NotBefore` collapses steps 2-3 into one. The cost is that clients holding a cached JWKS will see an unknown `kid` for up to 5 min (or up to 12 h for clients without refresh-on-unknown-`kid`).

If a key is **compromised**, skip the waiting: remove the old secret immediately and accept that users must sign in again.

## Open points / not verified

- No authoritative Fly per-secret size limit exists. The 128 KiB figure is the Linux per-env-string limit, not a Fly guarantee.
- The PFX size figures are estimates. `base64 -w0` is GNU coreutils syntax; on macOS use `base64 -i file`.
- How Doorman's own relying parties cache JWKS depends on their libraries. The 12 h / 5 min numbers apply to Microsoft.IdentityModel clients only.
