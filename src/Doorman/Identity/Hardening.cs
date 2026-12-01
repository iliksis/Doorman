using System.Threading.RateLimiting;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Caching.Memory;
using OpenIddict.Abstractions;

namespace Doorman.Identity;

/// <summary>Spec §8: rate limits, forwarded headers, CSP, HSTS.</summary>
public static class Hardening
{
    private static readonly TimeSpan CspCacheTime = TimeSpan.FromMinutes(1);

    public static void AddDoormanHardening(this IServiceCollection services)
    {
        services.AddMemoryCache();
        services.AddHsts(o => { o.MaxAge = TimeSpan.FromDays(365); o.IncludeSubDomains = false; o.Preload = false; });
        services.Configure<ForwardedHeadersOptions>(o =>
        {
            o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            // Fly's proxy address is not fixed; the app is only reachable through it.
            o.KnownIPNetworks.Clear();
            o.KnownProxies.Clear();
        });
        services.AddRateLimiter(o =>
        {
            o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            o.OnRejected = (ctx, _) =>
            {
                // The sliding window reports no retry time; its segment is 10s, so 60s is a safe upper bound.
                var seconds = ctx.Lease.TryGetMetadata(MetadataName.RetryAfter, out var after) ? (int)Math.Ceiling(after.TotalSeconds) : 60;
                ctx.HttpContext.Response.Headers.RetryAfter = seconds.ToString();
                return ValueTask.CompletedTask;
            };
            o.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(ctx =>
            {
                if (!HttpMethods.IsPost(ctx.Request.Method)) return RateLimitPartition.GetNoLimiter("");
                var path = new PathString(ctx.Request.Path.Value!.TrimEnd('/')); // routing also serves /login/
                var ip = ctx.ClientIp() ?? "unknown";
                // shortcut: fixed values from the spec; retune once real traffic is known.
                if (path.StartsWithSegments("/connect/token") || path.StartsWithSegments("/connect/introspect") || path.StartsWithSegments("/connect/revoke")) // these take client secrets
                    return RateLimitPartition.GetSlidingWindowLimiter($"token|{ip}", _ => new SlidingWindowRateLimiterOptions
                        { PermitLimit = 600, Window = TimeSpan.FromMinutes(1), SegmentsPerWindow = 6, QueueLimit = 0 });
                var limit = path.Equals("/login", StringComparison.OrdinalIgnoreCase) ? 60
                    : path.Equals("/register", StringComparison.OrdinalIgnoreCase) || path.Equals("/Account/Reset", StringComparison.OrdinalIgnoreCase) ? 10
                    : 0;
                return limit == 0 ? RateLimitPartition.GetNoLimiter("")
                    : RateLimitPartition.GetFixedWindowLimiter($"{path.Value!.ToLowerInvariant()}|{ip}", _ => new FixedWindowRateLimiterOptions
                        { PermitLimit = limit, Window = TimeSpan.FromMinutes(15), QueueLimit = 0 });
            });
        });
    }

    public static void UseDoormanHardening(this WebApplication app)
    {
        app.UseForwardedHeaders();
        app.UseHsts(); // skips localhost by default, so dev is unaffected
        app.Use(async (ctx, next) =>
        {
            var csp = await FormActionCsp(ctx.RequestServices);
            ctx.Response.OnStarting(() => { ctx.Response.Headers.ContentSecurityPolicy = csp; return Task.CompletedTask; });
            await next();
        });
        app.UseRateLimiter();
    }

    private static Task<string> FormActionCsp(IServiceProvider sp) =>
        sp.GetRequiredService<IMemoryCache>().GetOrCreateAsync("csp", async e =>
        {
            // shortcut: a new App's origin is allowed after at most this TTL; invalidate the entry from the admin UI when it exists.
            e.AbsoluteExpirationRelativeToNow = CspCacheTime;
            var apps = sp.GetRequiredService<IOpenIddictApplicationManager>();
            var origins = new SortedSet<string>(StringComparer.Ordinal);
            await foreach (var a in apps.ListAsync())
                foreach (var uri in await apps.GetRedirectUrisAsync(a))
                    if (Uri.TryCreate(uri, UriKind.Absolute, out var u) && u.Scheme is "http" or "https")
                        origins.Add(u.GetLeftPart(UriPartial.Authority));
            return "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
                + string.Concat(origins.Select(o => " " + o));
        })!;
}
