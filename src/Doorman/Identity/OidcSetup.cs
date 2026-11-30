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
                o.SetAuthorizationEndpointUris("/connect/authorize").SetTokenEndpointUris("/connect/token");
                o.AllowAuthorizationCodeFlow().AllowRefreshTokenFlow().RequireProofKeyForCodeExchange();
                o.RegisterScopes(Scopes.OpenId, Scopes.Profile, Scopes.OfflineAccess);
                o.SetAccessTokenLifetime(TokenLifetime).SetIdentityTokenLifetime(TokenLifetime)
                    .SetRefreshTokenLifetime(RefreshLifetime);
                // Fly terminates TLS, so Kestrel sees http; the Secure cookie and HSTS cover transport security.
                o.UseAspNetCore().EnableAuthorizationEndpointPassthrough().EnableTokenEndpointPassthrough()
                    .DisableTransportSecurityRequirement();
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
    }

    private static async Task<IResult> Authorize(HttpContext ctx, IOpenIddictApplicationManager apps,
        IOpenIddictAuthorizationManager authorizations, UserManager<DoormanUser> users)
    {
        var request = ctx.GetOpenIddictServerRequest()!;
        var cookie = await ctx.AuthenticateAsync(AuthSetup.Scheme);
        if (!cookie.Succeeded)
            return Results.Challenge(new AuthenticationProperties { RedirectUri = ctx.Request.PathBase + ctx.Request.Path + ctx.Request.QueryString },
                [AuthSetup.Scheme]);

        var sid = cookie.Principal!.FindFirstValue(AuthSetup.SessionClaim)!;
        var user = (await users.FindByIdAsync(cookie.Principal.FindFirstValue(ClaimTypes.NameIdentifier)!))!;
        var app = (await apps.FindByClientIdAsync(request.ClientId!))!; // the server already validated the client

        var identity = new ClaimsIdentity("Doorman", Claims.Name, Claims.Role);
        identity.SetClaim(Claims.Subject, user.Id).SetClaim(Claims.Name, user.DisplayName is { Length: > 0 } n ? n : user.UserName);
        // Private claim (no destination): lives in the code and refresh token so later requests know their Session.
        identity.SetClaim(AuthSetup.SessionClaim, sid);
        identity.SetScopes(request.GetScopes());

        var descriptor = new OpenIddictAuthorizationDescriptor
        {
            Subject = user.Id, Type = AuthorizationTypes.Permanent, Status = Statuses.Valid,
            ApplicationId = await apps.GetIdAsync(app),
        };
        descriptor.Scopes.UnionWith(identity.GetScopes());
        descriptor.Properties[AuthSetup.SessionClaim] = JsonSerializer.SerializeToElement(sid); // spec §2: the Session each Authorization came from
        var authorization = await authorizations.CreateAsync(descriptor);
        identity.SetAuthorizationId(await authorizations.GetIdAsync(authorization));
        identity.SetDestinations(c => c.Type is Claims.Subject or Claims.Name
            ? [Destinations.AccessToken, Destinations.IdentityToken] : []);

        return Results.SignIn(new ClaimsPrincipal(identity), authenticationScheme: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private static async Task<IResult> Token(HttpContext ctx, AuditWriter audit, DoormanDbContext db)
    {
        var request = ctx.GetOpenIddictServerRequest()!;
        if (!request.IsAuthorizationCodeGrantType() && !request.IsRefreshTokenGrantType())
            return Results.Forbid(authenticationSchemes: [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);

        var principal = (await ctx.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal!;
        if (request.IsAuthorizationCodeGrantType() && principal.FindFirstValue(AuthSetup.SessionClaim) is { } sid)
        {
            // Once per App and Session: the Details text is the dedup key.
            var details = JsonSerializer.Serialize(new { sessionId = sid });
            if (!await db.AuditEvents.AnyAsync(e => e.EventType == "token.first_issued" && e.AppId == request.ClientId && e.Details == details))
                await audit.WriteAsync("token.first_issued", principal.GetClaim(Claims.Subject), request.ClientId, ctx.ClientIp(), new { sessionId = sid });
        }
        return Results.SignIn(principal, authenticationScheme: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }
}
