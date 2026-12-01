using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Doorman.Audit;
using Doorman.Data;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Doorman.Identity;

public static class OidcSetup
{
    public static readonly TimeSpan TokenLifetime = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan RefreshLifetime = TimeSpan.FromDays(14);

    public static void AddDoormanOidc(this WebApplicationBuilder builder)
    {
        builder.AddCertificates();
        builder.Services.AddOpenIddict()
            .AddCore(o => o.UseEntityFrameworkCore().UseDbContext<DoormanDbContext>())
            .AddServer(o =>
            {
                o.SetAuthorizationEndpointUris("/connect/authorize").SetTokenEndpointUris("/connect/token")
                    .SetEndSessionEndpointUris("/connect/endsession").SetIntrospectionEndpointUris("/connect/introspect")
                    .SetRevocationEndpointUris("/connect/revoke");
                o.AllowAuthorizationCodeFlow().AllowRefreshTokenFlow().RequireProofKeyForCodeExchange();
                o.RegisterScopes(Scopes.OpenId, Scopes.Profile, Scopes.OfflineAccess);
                o.SetAccessTokenLifetime(TokenLifetime).SetIdentityTokenLifetime(TokenLifetime)
                    .SetRefreshTokenLifetime(RefreshLifetime);
                // Fly terminates TLS, so Kestrel sees http; the Secure cookie and HSTS cover transport security.
                o.UseAspNetCore().EnableAuthorizationEndpointPassthrough().EnableTokenEndpointPassthrough().EnableEndSessionEndpointPassthrough()
                    .DisableTransportSecurityRequirement();
                // Spec ยง3: revocation for every client without per-App permission; OpenIddict itself refuses introspection from public clients.
                o.IgnoreEndpointPermissions();
            });
    }

    private static void AddCertificates(this WebApplicationBuilder builder)
    {
        // Read lazily so test configuration (applied after the builder runs) is seen. Fail loudly: a missing secret must not fall back to ephemeral keys.
        builder.Services.AddOptions<OpenIddictServerOptions>().Configure<IConfiguration>((o, config) =>
        {
            o.SigningCredentials.Add(new SigningCredentials(new X509SecurityKey(LoadCertificate(config, "Oidc:SigningCertificate")), SecurityAlgorithms.RsaSha256));
            o.EncryptionCredentials.Add(new EncryptingCredentials(new X509SecurityKey(LoadCertificate(config, "Oidc:EncryptionCertificate")),
                SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256CbcHmacSha512));
        });
    }

    private static X509Certificate2 LoadCertificate(IConfiguration config, string key) =>
        config[key] is { Length: > 0 } b64
            ? X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(b64), null)
            : throw new InvalidOperationException($"{key} (base64 PFX) is not configured.");

    public static void MapDoormanOidc(this WebApplication app)
    {
        app.MapMethods("/connect/authorize", ["GET", "POST"], Authorize).AllowAnonymous();
        app.MapPost("/connect/token", Token).AllowAnonymous();
        app.MapMethods("/connect/endsession", ["GET", "POST"], EndSession).AllowAnonymous();
    }

    private static async Task<IResult> Authorize(HttpContext ctx, IOpenIddictApplicationManager apps,
        IOpenIddictAuthorizationManager authorizations, UserManager<DoormanUser> users, TimeProvider time, DoormanDbContext db)
    {
        var request = ctx.GetOpenIddictServerRequest()!;
        var cookie = await ctx.AuthenticateAsync(AuthSetup.Scheme);
        if (!cookie.Succeeded)
            return Results.Challenge(new AuthenticationProperties { RedirectUri = ctx.Request.PathBase + ctx.Request.Path + ctx.Request.QueryString },
                [AuthSetup.Scheme]);

        var sid = cookie.Principal!.FindFirstValue(AuthSetup.SessionClaim)!;
        var user = (await users.FindByIdAsync(cookie.Principal.FindFirstValue(ClaimTypes.NameIdentifier)!))!;
        var app = (await apps.FindByClientIdAsync(request.ClientId!))!; // the server already validated the client
        // Spec ง3: no Grant, no access.
        if (!await db.Grants.AnyAsync(g => g.UserId == user.Id && g.AppId == request.ClientId))
            return Results.Forbid(Denied("access_denied", "You have no access to this App."), [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);

        var identity = new ClaimsIdentity("Doorman", Claims.Name, Claims.Role);
        identity.SetClaim(Claims.Subject, user.Id).SetClaim(Claims.Name, user.DisplayName is { Length: > 0 } n ? n : user.UserName);
        // Private claim (no destination): lives in the code and refresh token so later requests know their Session.
        identity.SetClaim(AuthSetup.SessionClaim, sid);
        identity.SetScopes(request.GetScopes());

        var descriptor = new OpenIddictAuthorizationDescriptor
        {
            Subject = user.Id, Type = AuthorizationTypes.AdHoc, Status = Statuses.Valid, CreationDate = time.GetUtcNow(), // CreationDate: PruneAsync skips rows without one;
            // ad hoc: the hourly prune can remove them once their tokens are gone
            ApplicationId = await apps.GetIdAsync(app),
        };
        descriptor.Scopes.UnionWith(identity.GetScopes());
        descriptor.Properties[AuthSetup.SessionClaim] = JsonSerializer.SerializeToElement(sid); // spec ยง2: the Session each Authorization came from
        var authorization = await authorizations.CreateAsync(descriptor);
        identity.SetAuthorizationId(await authorizations.GetIdAsync(authorization));
        identity.SetDestinations(c => c.Type is Claims.Subject or Claims.Name
            ? [Destinations.AccessToken, Destinations.IdentityToken] : []);

        return Results.SignIn(new ClaimsPrincipal(identity), authenticationScheme: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private static AuthenticationProperties Denied(string error, string description) => new(new Dictionary<string, string?>
    {
        [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
        [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description,
    });

    // JSON_ARRAY keeps `roles` an array even with one element (ADR 0002). It must be set at the token endpoint: the authorization code
    // and refresh token store claims without value types, which collapses a single-element array to a string.
    private static void SetRoles(ClaimsIdentity identity, string role)
    {
        identity.RemoveClaims("roles");
        identity.AddClaim(new Claim("roles", JsonSerializer.Serialize(new[] { role }), "JSON_ARRAY")
            .SetDestinations(Destinations.AccessToken, Destinations.IdentityToken));
    }

    private static async Task<IResult> Token(HttpContext ctx, AuditWriter audit, DoormanDbContext db, SessionService sessions)
    {
        var request = ctx.GetOpenIddictServerRequest()!;
        if (!request.IsAuthorizationCodeGrantType() && !request.IsRefreshTokenGrantType())
            return Results.Forbid(authenticationSchemes: [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);

        var principal = (await ctx.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal!;
        if (request.IsRefreshTokenGrantType() && principal.FindFirstValue(AuthSetup.SessionClaim) is { } rsid)
        {
            // Spec ยง3: the Session behind the refresh token must still be live (also bumps last-seen).
            if (await sessions.RejectionAsync(rsid) is { } reason)
            {
                await audit.WriteAsync("refresh.rejected", principal.GetClaim(Claims.Subject), request.ClientId, ctx.ClientIp(), new { sessionId = rsid, reason });
                return Results.Forbid(Denied(Errors.InvalidGrant, "The session is no longer valid."),
                    [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
            }
        }
        // Spec ง3: the Grant must still exist; the roles claim is rebuilt from it on every code exchange and refresh.
        var sub = principal.GetClaim(Claims.Subject);
        var role = await db.Grants.Where(g => g.UserId == sub && g.AppId == request.ClientId).Select(g => g.Role).FirstOrDefaultAsync();
        if (role is null)
        {
            if (request.IsRefreshTokenGrantType())
                await audit.WriteAsync("refresh.rejected", sub, request.ClientId, ctx.ClientIp(), new { reason = "grant removed" });
            return Results.Forbid(Denied(Errors.InvalidGrant, "The user has no access to this App."), [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
        }
        SetRoles((ClaimsIdentity)principal.Identity!, role);
        if (request.IsAuthorizationCodeGrantType() && principal.FindFirstValue(AuthSetup.SessionClaim) is { } sid)
        {
            // Once per App and Session: the Details text is the dedup key.
            var details = JsonSerializer.Serialize(new { sessionId = sid });
            if (!await db.AuditEvents.AnyAsync(e => e.EventType == "token.first_issued" && e.AppId == request.ClientId && e.Details == details))
                await audit.WriteAsync("token.first_issued", principal.GetClaim(Claims.Subject), request.ClientId, ctx.ClientIp(), new { sessionId = sid });
        }
        return Results.SignIn(principal, authenticationScheme: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private static async Task<IResult> EndSession(HttpContext ctx, SessionService sessions, AuditWriter audit)
    {
        // A bare GET must not log anyone out (any page could embed it): require an id_token_hint OpenIddict has validated.
        var hint = (await ctx.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal;
        if (hint is null) return Results.Redirect("/");

        var cookie = await ctx.AuthenticateAsync(AuthSetup.Scheme);
        var userId = cookie.Principal?.FindFirstValue(ClaimTypes.NameIdentifier);
        if (cookie.Succeeded && userId == hint.GetClaim(Claims.Subject))
        {
            if (cookie.Principal!.FindFirstValue(AuthSetup.SessionClaim) is { } sid) await sessions.RevokeAsync(sid);
            await audit.WriteAsync("sign-out", userId, ip: ctx.ClientIp());
            await ctx.SignOutAsync(AuthSetup.Scheme);
        }
        // OpenIddict validates and performs the post_logout_redirect_uri redirect, if any.
        return Results.SignOut(authenticationSchemes: [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
    }
}
