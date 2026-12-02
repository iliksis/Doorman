using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace Doorman.Sdk.AspNetCore;

/// <summary>The three operations an App implements. Values are opaque strings; keys are hashes of cookie values.</summary>
public interface IAppSessionStore
{
    Task<string?> GetAsync(string key);
    Task PutAsync(string key, string value, DateTimeOffset expiresAt); // insert or overwrite
    Task DeleteAsync(string key);
}

/// <summary>For tests only.</summary>
public sealed class InMemorySessionStore : IAppSessionStore
{
    readonly Dictionary<string, (string Value, DateTimeOffset ExpiresAt)> _rows = new();
    public int Count { get { lock (_rows) return _rows.Count; } }
    public IReadOnlyList<string> Values { get { lock (_rows) return _rows.Values.Select(r => r.Value).ToList(); } }
    public Task<string?> GetAsync(string key) { lock (_rows) return Task.FromResult(_rows.TryGetValue(key, out var r) ? r.Value : null); }
    public Task PutAsync(string key, string value, DateTimeOffset expiresAt) { lock (_rows) _rows[key] = (value, expiresAt); return Task.CompletedTask; }
    public Task DeleteAsync(string key) { lock (_rows) _rows.Remove(key); return Task.CompletedTask; }
}

public sealed record DoormanUser(string Sub, string Name, string[] Roles);

public sealed class DoormanSdkOptions
{
    public string Issuer { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string ClientSecret { get; set; } = "";
    /// <summary>Absolute URL of the callback route; must be registered in Doorman.</summary>
    public string RedirectUri { get; set; } = "";
    public IAppSessionStore SessionStore { get; set; } = null!;
    /// <summary>Called after sign-in; returns the App's local user id.</summary>
    public Func<DoormanUser, Task<string>> OnUser { get; set; } = null!;
    public string DeniedPath { get; set; } = "/auth/denied";
    /// <summary>Optional; must be registered in Doorman. Where Doorman sends the browser after sign-out.</summary>
    public string? PostLogoutRedirectUri { get; set; }
    public string CookieName { get; set; } = "doorman_session";
    public bool SecureCookies { get; set; } = true;
    /// <summary>Named HttpClient used for all calls to Doorman; override its handler in tests.</summary>
    public string HttpClientName { get; set; } = "doorman-sdk";
}

public static class DoormanSdkExtensions
{
    /// <summary>Claim holding the id returned by the user hook.</summary>
    public const string LocalIdClaim = "doorman_local_id";
    const string OidcScheme = "Doorman";

    public static IServiceCollection AddDoormanSdk(this IServiceCollection services, Action<DoormanSdkOptions> configure)
    {
        services.Configure(configure);
        services.AddHttpClient(new DoormanSdkOptions().HttpClientName);
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<TicketStore>();
        services.AddSingleton<TokenRefresher>();

        services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
            .AddCookie()
            .AddOpenIdConnect(OidcScheme, _ => { });

        services.AddOptions<CookieAuthenticationOptions>(CookieAuthenticationDefaults.AuthenticationScheme)
            .Configure<IOptions<DoormanSdkOptions>, TicketStore, TimeProvider, TokenRefresher>((c, sdk, store, time, refresher) =>
            {
                c.Cookie.Name = sdk.Value.CookieName;
                c.Cookie.HttpOnly = true;
                c.Cookie.SameSite = SameSiteMode.Lax;
                c.Cookie.SecurePolicy = sdk.Value.SecureCookies ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;
                c.ExpireTimeSpan = TicketStore.Lifetime;
                // The handler's sliding renewal would re-save the ticket as loaded, undoing a refresh made in the same request; the refresher extends the lifetime itself.
                c.SlidingExpiration = false;
                c.SessionStore = store;
                c.TimeProvider = time;
                c.Events.OnValidatePrincipal = refresher.ValidateAsync;
                // API routes answer 401, never a redirect.
                c.Events.OnRedirectToLogin = ctx => { ctx.Response.StatusCode = 401; return Task.CompletedTask; };
                c.Events.OnRedirectToAccessDenied = ctx => { ctx.Response.StatusCode = 403; return Task.CompletedTask; };
            });

        services.AddOptions<OpenIdConnectOptions>(OidcScheme)
            .Configure<IOptions<DoormanSdkOptions>, IHttpClientFactory, TimeProvider>((o, sdk, http, time) =>
            {
                var s = sdk.Value;
                o.SignInScheme = CookieAuthenticationDefaults.AuthenticationScheme;
                o.Authority = s.Issuer;
                o.ClientId = s.ClientId;
                o.ClientSecret = s.ClientSecret;
                o.ResponseType = OpenIdConnectResponseType.Code;
                o.ResponseMode = OpenIdConnectResponseMode.Query; // form_post is a cross-site POST that drops the Lax correlation cookie
                o.UsePkce = true;
                o.SaveTokens = true; // lands in the server-side ticket, never in the cookie
                o.MapInboundClaims = false;
                o.GetClaimsFromUserInfoEndpoint = false;
                o.CallbackPath = new Uri(s.RedirectUri).AbsolutePath;
                o.RemoteSignOutPath = PathString.Empty; // a GET to /signout-oidc would end the App session; Doorman has no front-channel logout
                o.Scope.Clear();
                foreach (var scope in new[] { "openid", "profile", "offline_access" }) o.Scope.Add(scope);
                o.TokenValidationParameters.NameClaimType = "name";
                o.TokenValidationParameters.RoleClaimType = "roles";
                o.Backchannel = http.CreateClient(s.HttpClientName);
                o.TimeProvider = time;
                o.NonceCookie.SameSite = o.CorrelationCookie.SameSite = SameSiteMode.Lax;
                o.NonceCookie.SecurePolicy = o.CorrelationCookie.SecurePolicy = s.SecureCookies ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;
                o.Events.OnTokenValidated = async ctx =>
                {
                    var p = ctx.Principal!;
                    var user = new DoormanUser(
                        p.FindFirstValue("sub")!,
                        p.FindFirstValue("name") ?? "",
                        p.FindAll("roles").Select(c => c.Value).ToArray());
                    string id;
                    try { id = await s.OnUser(user); }
                    catch (Exception e) { throw new UserHookException(e); }
                    ((ClaimsIdentity)p.Identity!).AddClaim(new Claim(LocalIdClaim, id));
                };
                o.Events.OnRemoteFailure = ctx =>
                {
                    var denied = ctx.Request.Query["error"] == "access_denied";
                    if (denied) ctx.Response.Redirect(s.DeniedPath);
                    else
                    {
                        // Logged so a bad client secret (invalid_client) is visible; the response carries no detail.
                        ctx.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("Doorman.Sdk")
                            .LogError(ctx.Failure, "Doorman sign-in failed");
                        ctx.Response.StatusCode = ctx.Failure is UserHookException ? 500 : 400;
                    }
                    ctx.HandleResponse();
                    return Task.CompletedTask;
                };
            });

        return services;
    }

    /// <summary>Call after UseRouting, before UseAuthorization.</summary>
    public static IApplicationBuilder UseDoormanSdk(this IApplicationBuilder app) => app
        .Use(async (ctx, next) =>
        {
            // A refresh that could not complete (Doorman down, bad secret): 503, the App session is kept.
            try { await next(ctx); }
            catch (DoormanUnavailableException e) when (!ctx.Response.HasStarted)
            {
                ctx.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("Doorman.Sdk").LogError(e, "Doorman refresh unavailable");
                ctx.Response.StatusCode = 503;
            }
        })
        .UseAuthentication()
        .Use((ctx, next) =>
        {
            // CSRF: SameSite=Lax plus a custom header on every cookie-authenticated write. Logout is checked even without a session.
            var safe = HttpMethods.IsGet(ctx.Request.Method) || HttpMethods.IsHead(ctx.Request.Method) || HttpMethods.IsOptions(ctx.Request.Method);
            if (!safe && (ctx.User.Identity?.IsAuthenticated == true || ctx.Request.Path == "/auth/logout")
                && !ctx.Request.Headers.ContainsKey("X-Requested-With"))
            {
                ctx.Response.StatusCode = 403;
                return Task.CompletedTask;
            }
            return next(ctx);
        });

    public static IEndpointRouteBuilder MapDoormanSdk(this IEndpointRouteBuilder app)
    {
        app.MapGet("/auth/login", (string? returnUrl) => Results.Challenge(
            new AuthenticationProperties { RedirectUri = SafeReturnUrl(returnUrl) }, [OidcScheme])).AllowAnonymous();

        app.MapGet("/auth/user", (ClaimsPrincipal user) => user.Identity?.IsAuthenticated == true
            ? Results.Ok(new
            {
                sub = user.FindFirstValue("sub"),
                name = user.FindFirstValue("name"),
                roles = user.FindAll("roles").Select(c => c.Value).ToArray(),
            })
            : Results.Unauthorized()).AllowAnonymous();

        app.MapPost("/auth/logout", async (HttpContext ctx, IOptions<DoormanSdkOptions> sdk, IOptionsMonitor<OpenIdConnectOptions> oidc) =>
        {
            var idToken = await ctx.GetTokenAsync(CookieAuthenticationDefaults.AuthenticationScheme, "id_token");
            await ctx.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme); // deletes the App session row and the cookie
            var after = sdk.Value.PostLogoutRedirectUri;
            if (idToken is null) return Results.Ok(new { redirect = after ?? "/" });
            // The App session is already gone; if Doorman can't give an end-session URL, still answer 200.
            try
            {
                var config = await oidc.Get(OidcScheme).ConfigurationManager!.GetConfigurationAsync(ctx.RequestAborted);
                if (!string.IsNullOrEmpty(config.EndSessionEndpoint))
                    return Results.Ok(new { redirect = new OpenIdConnectMessage { IssuerAddress = config.EndSessionEndpoint, IdTokenHint = idToken, PostLogoutRedirectUri = after }.CreateLogoutRequestUrl() });
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                ctx.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("Doorman.Sdk").LogWarning(e, "Doorman end-session URL unavailable");
            }
            return Results.Ok(new { redirect = after ?? "/" });
        }).AllowAnonymous();

        return app;
    }

    // Relative paths only: a single leading '/', not '//' or '/\'. Browsers drop tabs and newlines inside a URL, so no control characters or backslashes anywhere.
    static string SafeReturnUrl(string? url) =>
        url is ['/', not ('/' or '\\'), ..] && !url.Any(c => char.IsControl(c) || c == '\\') ? url : "/";
}

sealed class UserHookException(Exception inner) : Exception("The OnUser hook threw.", inner);

/// <summary>Cookie ticket store: the cookie carries a random key, the ticket lives in the App's store under its hash.</summary>
sealed class TicketStore(IOptions<DoormanSdkOptions> options, TimeProvider time) : ITicketStore
{
    /// <summary>Doorman's refresh-token lifetime; a garbage bound, not a session timer.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromDays(14);
    IAppSessionStore Store => options.Value.SessionStore;

    public async Task<string> StoreAsync(AuthenticationTicket ticket)
    {
        var key = Base64Url(RandomNumberGenerator.GetBytes(32));
        await RenewAsync(key, ticket);
        return key;
    }

    public Task RenewAsync(string key, AuthenticationTicket ticket) =>
        Store.PutAsync(Hash(key), Convert.ToBase64String(TicketSerializer.Default.Serialize(ticket)), time.GetUtcNow() + Lifetime);

    public async Task<AuthenticationTicket?> RetrieveAsync(string key) =>
        await Store.GetAsync(Hash(key)) is { } v ? TicketSerializer.Default.Deserialize(Convert.FromBase64String(v)) : null;

    public Task RemoveAsync(string key) => Store.DeleteAsync(Hash(key));

    static string Hash(string key) => Base64Url(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(key)));
    static string Base64Url(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
