using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;

namespace Doorman.Sdk.AspNetCore;

/// <summary>The refresh could not be completed (not a definitive rejection); the middleware answers 503.</summary>
sealed class DoormanUnavailableException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>Refreshes an expired access token before the request is served. One flight per session key, in process.</summary>
sealed class TokenRefresher(
    IOptions<DoormanSdkOptions> options, IOptionsMonitor<OpenIdConnectOptions> oidc,
    IHttpClientFactory http, TimeProvider time, TicketStore store, ILoggerFactory logs)
{
    // The cookie handler stores the ticket key in this claim of the cookie ticket.
    const string SessionIdClaim = "Microsoft.AspNetCore.Authentication.Cookies-SessionId";
    readonly ConcurrentDictionary<string, Lazy<Task<AuthenticationTicket?>>> _flights = new();
    readonly ILogger _log = logs.CreateLogger("Doorman.Sdk");

    public async Task ValidateAsync(CookieValidatePrincipalContext ctx)
    {
        if (!Expired(ctx.Properties) && !Pending(ctx.Properties)) return;
        // The loaded ticket does not carry the key; only the (encrypted) cookie ticket does.
        var cookie = ctx.Options.CookieManager.GetRequestCookie(ctx.HttpContext, ctx.Options.Cookie.Name!);
        if (ctx.Options.TicketDataFormat.Unprotect(cookie)?.Principal.FindFirstValue(SessionIdClaim) is not { } key)
        {
            ctx.RejectPrincipal(); // never serve a request on an expired token
            return;
        }

        // Lazy: GetOrAdd may run the factory twice, but only the stored Lazy is ever started.
        var flight = _flights.GetOrAdd(key, k => new(() => Task.Run(async () =>
        {
            try { return await RefreshAsync(k); } finally { _flights.TryRemove(k, out _); }
        })));
        if (await flight.Value is { } fresh)
        {
            ctx.ReplacePrincipal(fresh.Principal);
            ctx.Properties.StoreTokens(fresh.Properties.GetTokens());
            ctx.ShouldRenew = false; // already saved
        }
        else
        {
            ctx.RejectPrincipal();
            await ctx.HttpContext.SignOutAsync(ctx.Scheme.Name);
        }
    }

    bool Expired(AuthenticationProperties p) =>
        !DateTimeOffset.TryParse(p.GetTokenValue("expires_at"), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var at)
        || time.GetUtcNow() >= at;

    const string PendingHook = "doorman_hook_pending";
    static bool Pending(AuthenticationProperties p) => p.Items.ContainsKey(PendingHook);

    // Returns the refreshed ticket, or null when Doorman definitively rejected the session (deleted here).
    async Task<AuthenticationTicket?> RefreshAsync(string key)
    {
        // Re-read inside the flight: a request that loaded its ticket before an earlier flight finished must not refresh again.
        if (await store.RetrieveAsync(key) is not { } ticket) return null;
        if (Expired(ticket.Properties) && (ticket = await ExchangeAsync(key, ticket)) is null) return null;
        // A refresh whose ID token could not be applied yet (bad signature, throwing hook) is retried on the next request.
        return Pending(ticket.Properties) ? await ApplyIdTokenAsync(key, ticket) : ticket;
    }

    // One refresh-token POST. Saves the new tokens immediately: rotation already invalidated the old refresh token.
    async Task<AuthenticationTicket?> ExchangeAsync(string key, AuthenticationTicket ticket)
    {
        var s = options.Value;
        string body;
        try
        {
            var config = await oidc.Get("Doorman").ConfigurationManager!.GetConfigurationAsync(default);
            var res = await http.CreateClient(s.HttpClientName).PostAsync(config.TokenEndpoint, new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = ticket.Properties.GetTokenValue("refresh_token") ?? "",
                ["client_id"] = s.ClientId,
                ["client_secret"] = s.ClientSecret,
            }));
            body = await res.Content.ReadAsStringAsync();
            if (!res.IsSuccessStatusCode)
            {
                var error = TryGetString(body, "error");
                if (error == "invalid_grant")
                {
                    await store.RemoveAsync(key);
                    return null;
                }
                if (error == "invalid_client")
                    _log.LogCritical("Doorman rejected the refresh with invalid_client; check the client secret. Users are kept signed in.");
                throw new DoormanUnavailableException($"Token endpoint answered {(int)res.StatusCode}.");
            }
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or InvalidOperationException)
        {
            throw new DoormanUnavailableException("Doorman could not be reached.", e);
        }

        var json = TryParse(body);
        var idToken = TryGetString(body, "id_token");
        if (TryGetString(body, "access_token") is not { } access || json?.TryGetProperty("expires_in", out var exp) != true || !exp.TryGetInt32(out var seconds))
            throw new DoormanUnavailableException("Malformed refresh response.");

        var props = ticket.Properties;
        props.StoreTokens(new Dictionary<string, string?>
        {
            ["access_token"] = access,
            ["refresh_token"] = TryGetString(body, "refresh_token") ?? props.GetTokenValue("refresh_token"),
            ["id_token"] = idToken ?? props.GetTokenValue("id_token"),
            ["token_type"] = "Bearer",
            ["expires_at"] = (time.GetUtcNow() + TimeSpan.FromSeconds(seconds)).ToString("o", CultureInfo.InvariantCulture),
        }.Select(t => new AuthenticationToken { Name = t.Key, Value = t.Value! }));
        if (idToken is not null) props.Items[PendingHook] = "1"; // no ID token: stored name and Roles stay, hook skipped
        // 14 days from the last refresh; the cookie handler's sliding renewal is off (it would save a stale ticket).
        props.IssuedUtc = time.GetUtcNow();
        props.ExpiresUtc = props.IssuedUtc + TicketStore.Lifetime;
        var fresh = new AuthenticationTicket(new ClaimsPrincipal(ticket.Principal.Identities.First().Clone()), props, ticket.AuthenticationScheme);
        await store.RenewAsync(key, fresh);
        return fresh;
    }

    async Task<AuthenticationTicket> ApplyIdTokenAsync(string key, AuthenticationTicket ticket)
    {
        var s = options.Value;
        var o = oidc.Get("Doorman");
        JsonWebToken validated;
        try
        {
            var config = await o.ConfigurationManager!.GetConfigurationAsync(default);
            var p = o.TokenValidationParameters.Clone();
            p.ValidIssuer = config.Issuer;
            p.IssuerSigningKeys = config.SigningKeys;
            p.ValidAudience = s.ClientId;
            p.ValidateLifetime = false; // may be a retry long after issue; it came straight from the token endpoint
            var result = await new JsonWebTokenHandler().ValidateTokenAsync(ticket.Properties.GetTokenValue("id_token"), p);
            if (!result.IsValid)
            {
                o.ConfigurationManager.RequestRefresh(); // Doorman may have rotated its signing key
                throw new DoormanUnavailableException("Refreshed ID token failed validation.", result.Exception);
            }
            validated = (JsonWebToken)result.SecurityToken;
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or InvalidOperationException)
        {
            throw new DoormanUnavailableException("Doorman could not be reached.", e);
        }

        var user = new DoormanUser(validated.Subject, validated.GetClaim("name")?.Value ?? "",
            validated.Claims.Where(c => c.Type == "roles").Select(c => c.Value).ToArray());
        var id = await s.OnUser(user); // a throw leaves the pending marker, so the next request retries
        var identity = ticket.Principal.Identities.First().Clone();
        foreach (var c in identity.FindAll(c => c.Type is "name" or "roles" or DoormanSdkExtensions.LocalIdClaim).ToList()) identity.RemoveClaim(c);
        identity.AddClaim(new Claim("name", user.Name));
        foreach (var r in user.Roles) identity.AddClaim(new Claim("roles", r));
        identity.AddClaim(new Claim(DoormanSdkExtensions.LocalIdClaim, id));
        ticket.Properties.Items.Remove(PendingHook);
        var fresh = new AuthenticationTicket(new ClaimsPrincipal(identity), ticket.Properties, ticket.AuthenticationScheme);
        await store.RenewAsync(key, fresh);
        return fresh;
    }

    static JsonElement? TryParse(string body)
    {
        try { return JsonDocument.Parse(body).RootElement; }
        catch (JsonException) { return null; }
    }

    static string? TryGetString(string body, string name)
    {
        try { return JsonDocument.Parse(body).RootElement.TryGetProperty(name, out var v) ? v.GetString() : null; }
        catch (JsonException) { return null; }
    }
}
