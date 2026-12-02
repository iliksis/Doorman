using System.Net;
using Doorman.Data;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;

namespace Doorman.Identity;

public static class AuthSetup
{
    public const string Scheme = "Doorman.Session";
    public const string SessionClaim = "sid";
    public const string AdminPolicy = "Admin";

    public static void AddDoormanAuth(this IServiceCollection services)
    {
        services.AddIdentityCore<DoormanUser>(o =>
        {
            o.Password.RequiredLength = 12; // no composition rules
            o.Password.RequireDigit = o.Password.RequireLowercase = o.Password.RequireUppercase =
                o.Password.RequireNonAlphanumeric = false;
            o.Password.RequiredUniqueChars = 1;
            o.Lockout.MaxFailedAccessAttempts = 5;
            o.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
            o.Lockout.AllowedForNewUsers = true;
        }).AddEntityFrameworkStores<DoormanDbContext>().AddSignInManager()
            .AddDefaultTokenProviders();
        services.Configure<DataProtectionTokenProviderOptions>(o => o.TokenLifespan = ResetLinkService.Lifetime);

        services.AddAuthentication(Scheme).AddCookie(Scheme, o =>
        {
            o.Cookie.Name = "doorman.session";
            o.Cookie.HttpOnly = true;
            o.LoginPath = "/login";
            o.ExpireTimeSpan = SessionService.MaxAge; // hard cap; the server-side Session enforces the rest
            o.SlidingExpiration = false;
            o.Events.OnRedirectToAccessDenied = ctx => { ctx.Response.StatusCode = StatusCodes.Status403Forbidden; return Task.CompletedTask; };
            o.Events.OnValidatePrincipal = async ctx =>
            {
                var sid = ctx.Principal?.FindFirst(SessionClaim)?.Value;
                var sessions = ctx.HttpContext.RequestServices.GetRequiredService<SessionService>();
                if (sid is null || !await sessions.ValidateAsync(sid))
                {
                    ctx.RejectPrincipal();
                    await ctx.HttpContext.SignOutAsync(Scheme);
                }
            };
        });
        // The cookie handler must read the same (fakeable) clock as the rest of the app.
        services.AddOptions<CookieAuthenticationOptions>(Scheme)
            .Configure<TimeProvider>((o, t) => o.TimeProvider = t);
        // Fly terminates TLS, so the request looks like http; force Secure outside Development.
        services.AddOptions<CookieAuthenticationOptions>(Scheme)
            .Configure<IHostEnvironment>((o, e) =>
                o.Cookie.SecurePolicy = e.IsDevelopment() ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always);

        services.AddScoped<SessionService>();
        services.AddScoped<AppAccess>();
        services.AddScoped<ResetLinkService>();
        services.AddScoped<UserAdminService>();
        services.AddScoped<IAuthorizationHandler, AdminHandler>();
        services.AddAuthorizationBuilder()
            .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build())
            .AddPolicy(AdminPolicy, p => p.RequireAuthenticatedUser().AddRequirements(new AdminRequirement()));
    }

    /// <summary>Fly's client IP header (only when TrustFlyClientIp is on, i.e. behind Fly's proxy), else the socket address.</summary>
    public static string? ClientIp(this HttpContext ctx) =>
        (ctx.RequestServices.GetRequiredService<IConfiguration>().GetValue<bool>("TrustFlyClientIp")
            && IPAddress.TryParse(ctx.Request.Headers["Fly-Client-IP"].FirstOrDefault(), out var ip)
            ? ip.ToString() : null)
        ?? ctx.Connection.RemoteIpAddress?.ToString();
}
