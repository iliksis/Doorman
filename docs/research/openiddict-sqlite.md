# OpenIddict on .NET 10 with SQLite

Research for issue #7. Checked 2026-11-30 against OpenIddict **7.10.0** (`release/7.10.0` branch of `openiddict/openiddict-core`), the `openiddict-documentation` repo, the `openiddict-samples` repo and Microsoft Learn.

## TL;DR

- Use **OpenIddict 7.x, latest 7.10.0**. .NET 10 TFMs arrived in 7.2.0. 8.0 is still in preview.
- The EF Core stores work on SQLite as they are: they store `DateTime` (UTC), not `DateTimeOffset`, and use a GUID string as the concurrency token that the app sets. The official samples run on SQLite.
- `OpenIddict.Quartz` (or a ~10-line `BackgroundService` calling `PruneAsync`) can replace a custom token cleanup job.
- Re-check access in the **token endpoint passthrough** for `refresh_token` grants, then `Forbid(...)` with `invalid_grant` if the user is gone. This is the pattern in the official samples.
- Introspection and revocation need only `SetIntrospectionEndpointUris`/`SetRevocationEndpointUris` plus the `ept:introspection`/`ept:revocation` permission on each client. Public clients can call both, but introspection leaves out sensitive claims for them.

## 1. Which version supports .NET 10

- **7.2.0** (2025-11-11): "all the OpenIddict packages now offer a .NET 10.0 target framework moniker referencing .NET Extensions packages version 10.0." ([release notes](https://github.com/openiddict/openiddict-core/releases/tag/7.2.0))
- The latest stable is **7.10.0** (2026-11-29). Its `Directory.Build.props` targets `net8.0; net9.0; net10.0; net11.0` ([source](https://github.com/openiddict/openiddict-core/blob/release/7.10.0/Directory.Build.props)). The docs pin `Version="7.10.0"` in their package snippets.
- 7.10.0 fixes two security advisories (a refresh-token race during chain revocation, GHSA-46m5-h4wg-43f6, plus a client-side issue) and the release says "Upgrading to OpenIddict 7.10.0 ... is strongly recommended" ([release notes](https://github.com/openiddict/openiddict-core/releases/tag/7.10.0)). **Minimum version for Doorman: 7.10.0.**
- After 7.10.0, a detected refresh token reuse revokes the whole **authorization**, so clients must run a new authorization flow (same release notes).
- 8.0.0 is at preview 7. It drops EF Core 2.3/netstandard and is .NET 10-centric ([8.0.0-preview.1 notes](https://github.com/openiddict/openiddict-core/releases/tag/8.0.0-preview.1)). It is not needed now.

## 2. EF Core stores on SQLite

**DateTimeOffset.** Microsoft documents that SQLite can compare `DateTimeOffset` for equality only. Comparison and ordering "aren't translated to SQL and have to be evaluated on the client", and they recommend `DateTime` stored in UTC instead ([EF Core SQLite limitations](https://learn.microsoft.com/en-us/ef/core/providers/sqlite/limitations#query-limitations)). OpenIddict's EF Core entities already do this: `CreationDate`, `ExpirationDate` and `RedemptionDate` are `DateTime?` ([OpenIddictEntityFrameworkCoreToken.cs](https://github.com/openiddict/openiddict-core/blob/release/7.10.0/src/OpenIddict.EntityFrameworkCore.Models/OpenIddictEntityFrameworkCoreToken.cs)). `PruneAsync` converts its threshold with `threshold.UtcDateTime` before it builds the query ([OpenIddictEntityFrameworkCoreTokenStore.cs](https://github.com/openiddict/openiddict-core/blob/release/7.10.0/src/OpenIddict.EntityFrameworkCore/Stores/OpenIddictEntityFrameworkCoreTokenStore.cs)), so no store query runs on the client. **Watch out for this in Doorman's own entities** (for example invites and expiries): use `DateTime` in UTC, or filters and sorts on those columns will run in memory or fail to translate. Identity's `LockoutEnd` is a `DateTimeOffset?`, but Identity only loads it and doesn't query on it.

**Concurrency tokens.** SQLite does not support "database-generated concurrency tokens" such as `rowversion` ([same MS page](https://learn.microsoft.com/en-us/ef/core/providers/sqlite/limitations#modeling-limitations)). OpenIddict doesn't use them. `ConcurrencyToken` is a `string` that defaults to `Guid.NewGuid().ToString()` and is configured with `.HasMaxLength(50).IsConcurrencyToken()` ([OpenIddictEntityFrameworkCoreTokenConfiguration.cs](https://github.com/openiddict/openiddict-core/blob/release/7.10.0/src/OpenIddict.EntityFrameworkCore/Configurations/OpenIddictEntityFrameworkCoreTokenConfiguration.cs)). The app sets it, so it works on SQLite. 7.10.0 also updates concurrency tokens during bulk revoke and prune.

**Migrations.** The docs say only "use migrations or recreate the database" after `options.UseOpenIddict()` on the `DbContext` options ([EF Core integration](https://documentation.openiddict.com/integrations/entity-framework-core)). Things that apply on SQLite ([MS limitations](https://learn.microsoft.com/en-us/ef/core/providers/sqlite/limitations#migrations-limitations)):
- `AlterColumn`, `DropColumn`, FK and PK changes work through a table rebuild. This only works for artifacts that are in the EF model.
- SQLite can't produce idempotent scripts. Use `dotnet ef database update` or `Database.MigrateAsync()` at startup. On a single Fly machine, migrating at startup is the simple option.
- Since EF9 there is a `__EFMigrationsLock` table. If the process dies mid-migration, the leftover lock row blocks later migrations until someone deletes it.
- Keep the default `string` keys, which match Identity. `ReplaceDefaultEntities<TKey>()` only matters if you want `Guid` keys.

**Proof it works:** the official Velusia sample server runs `UseSqlite(...)` together with `UseOpenIddict()` and `UseQuartz()` ([Velusia.Server/Program.cs](https://github.com/openiddict/openiddict-samples/blob/dev/samples/Velusia/Velusia.Server/Program.cs)). It calls `EnsureCreatedAsync`, but Doorman should use migrations.

**Isolation.** When bulk operations aren't available, pruning falls back to a `RepeatableRead` transaction. On EF Core 7+ (which includes .NET 10) it uses `ExecuteDeleteAsync`, so SQLite's single-writer locking is the only constraint.

## 3. Pruning: Quartz vs custom cleanup

`OpenIddict.Quartz` ([docs](https://documentation.openiddict.com/integrations/quartz)):

```csharp
services.AddQuartz(o => { o.UseSimpleTypeLoader(); o.UseInMemoryStore(); });
services.AddQuartzHostedService(o => o.WaitForJobsToComplete = true);
services.AddOpenIddict().AddCore(o => o.UseQuartz()); // optional: .SetMinimumTokenLifespan(...), .SetMinimumAuthorizationLifespan(...)
```

- The job runs **every hour**. Its first run is 1–10 minutes after startup ([OpenIddictQuartzExtensions.cs](https://github.com/openiddict/openiddict-core/blob/release/7.10.0/src/OpenIddict.Quartz/OpenIddictQuartzExtensions.cs)). It prunes tokens before authorizations ([OpenIddictQuartzJob.cs](https://github.com/openiddict/openiddict-core/blob/release/7.10.0/src/OpenIddict.Quartz/OpenIddictQuartzJob.cs)).
- By default it only removes entries **older than 14 days**. The minimum you can configure is 10 minutes.
- Tokens are deleted when `CreationDate < threshold` **and** at least one of these holds: the status is not `valid`/`inactive` (revoked or redeemed), the authorization is no longer `valid`, or the token has expired (`PruneAsync` in the token store, linked above). Authorization pruning removes authorizations that are not valid, and ad-hoc ones that have no valid tokens left.
- Each `PruneAsync` call is capped at 1,000 batches of 1,000 rows.

**Verdict:** this replaces a custom cleanup job **for OpenIddict tokens and authorizations**. It does not touch Doorman's own tables (invites and so on). There are two equal options:
1. `UseQuartz()`, which is two NuGet packages and is the documented path.
2. A `BackgroundService` with a `PeriodicTimer` that calls `IOpenIddictTokenManager.PruneAsync(now - 14d)` and then `IOpenIddictAuthorizationManager.PruneAsync(...)`. That avoids the Quartz dependency, and the same service can also clean Doorman's own tables. Both public manager methods exist ([OpenIddictTokenManager.cs](https://github.com/openiddict/openiddict-core/blob/release/7.10.0/src/OpenIddict.Core/Managers/OpenIddictTokenManager.cs)).

## 4. Re-checking app access and roles on every refresh

OpenIddict validates the refresh token itself (signature, expiry, stored status, reuse). Application-level checks are the host's job, in the token endpoint passthrough (`EnableTokenEndpointPassthrough()`). The official samples do it this way ([Velusia AuthorizationController.Exchange](https://github.com/openiddict/openiddict-samples/blob/dev/samples/Velusia/Velusia.Server/Controllers/AuthorizationController.cs)):

```csharp
if (request.IsAuthorizationCodeGrantType() || request.IsRefreshTokenGrantType())
{
    var result = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    var user = await _userManager.FindByIdAsync(result.Principal!.GetClaim(Claims.Subject)!);
    if (user is null || !await _signInManager.CanSignInAsync(user) /* || !HasAppAccess(user, request.ClientId) */)
        return Forbid(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme, new AuthenticationProperties(new Dictionary<string, string?>
        {
            [OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidGrant,
            [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = "The token is no longer valid."
        }));

    var identity = new ClaimsIdentity(result.Principal!.Claims, TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
    identity.SetClaims(Claims.Role, [.. await _userManager.GetRolesAsync(user)]); // refresh roles from DB
    identity.SetDestinations(GetDestinations);
    return SignIn(new ClaimsPrincipal(identity), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
}
```

For Doorman:
- Add the **app access check keyed on `request.ClientId`** to that condition. **Rebuild the role claims** from the database on every refresh, and don't copy them from the old principal.
- Return `invalid_grant`. RFC 6749 uses that error for a refresh token that is no longer valid, and clients treat it as "log in again".
- **Revoke proactively too.** When an admin removes access, call `IOpenIddictAuthorizationManager.RevokeBySubjectAsync(userId)` or `IOpenIddictTokenManager.RevokeAsync(subject, client, …)`. To revoke one app's authorization, find it and call `TryRevokeAsync`. After that, the next refresh fails at the OpenIddict level before it reaches the controller ([OpenIddictAuthorizationManager.cs](https://github.com/openiddict/openiddict-core/blob/release/7.10.0/src/OpenIddict.Core/Managers/OpenIddictAuthorizationManager.cs)). Access tokens stay valid until they expire unless the APIs use `EnableTokenEntryValidation()` or introspection ([token storage docs](https://documentation.openiddict.com/configuration/token-storage)). Keep access token lifetimes short.

## 5. Introspection and revocation

```csharp
services.AddOpenIddict().AddServer(o =>
{
    o.SetIntrospectionEndpointUris("connect/introspect")
     .SetRevocationEndpointUris("connect/revoke");
});
// per client descriptor:
Permissions = { Permissions.Endpoints.Introspection, Permissions.Endpoints.Revocation, ... }
```

- There is **no passthrough** for either endpoint. `OpenIddictServerAspNetCoreBuilder` only has passthroughs for authorization, end-session, end-user verification, error, token and userinfo. OpenIddict handles these two endpoints fully ([builder source](https://github.com/openiddict/openiddict-core/blob/release/7.10.0/src/OpenIddict.Server.AspNetCore/OpenIddictServerAspNetCoreBuilder.cs)).
- Each client needs the endpoint permission, `ept:introspection` or `ept:revocation`. Without it the request is rejected with "This client application is not allowed to use the introspection/revocation endpoint." (`ValidateEndpointPermissions` in [Introspection](https://github.com/openiddict/openiddict-core/blob/release/7.10.0/src/OpenIddict.Server/OpenIddictServerHandlers.Introspection.cs) and [Revocation](https://github.com/openiddict/openiddict-core/blob/release/7.10.0/src/OpenIddict.Server/OpenIddictServerHandlers.Revocation.cs) handlers).
- **Confidential clients** authenticate with `client_id` and `client_secret` (or another client authentication method). **Public clients** send only `client_id`, and both endpoints accept that.
- Callers can only introspect or revoke tokens where they appear as **presenter or audience** (access tokens) or **presenter** (refresh tokens). Otherwise the request fails with "The client application is not allowed to introspect/revoke the specified token."
- Only access and refresh tokens can be introspected (`unsupported_token_type` otherwise).
- In the introspection response, a public client, or a client that isn't listed as an audience of the access token, gets **no application-specific claims** (log IDs 6105/6107). It only gets `active`, standard and time claims. Introspection is mainly for confidential resource servers.
- **Practical setup:** give every client (SPA/native included) `ept:revocation` so logout can revoke its refresh token. Give `ept:introspection` only to confidential clients or resource servers that actually introspect.
