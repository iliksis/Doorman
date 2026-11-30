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
        }).AddEntityFrameworkStores<DoormanDbContext>().AddSignInManager();

        services.AddAuthentication(Scheme).AddCookie(Scheme, o =>
        {
            o.Cookie.Name = "doorman.session";
            o.Cookie.HttpOnly = true;
            o.LoginPath = "/login";
            o.ExpireTimeSpan = SessionService.MaxAge; // hard cap; the server-side Session enforces the rest
            o.SlidingExpiration = false;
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

        services.AddScoped<SessionService>();
        services.AddAuthorizationBuilder().SetFallbackPolicy(
            new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
    }

    /// <summary>Fly's client IP header, else the socket address.</summary>
    public static string? ClientIp(this HttpContext ctx) =>
        ctx.Request.Headers["Fly-Client-IP"].FirstOrDefault() ?? ctx.Connection.RemoteIpAddress?.ToString();
}
