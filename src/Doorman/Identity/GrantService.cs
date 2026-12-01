using Doorman.Audit;
using Doorman.Data;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace Doorman.Identity;

/// <summary>Roles, Grants and App deletion for the admin UI. <c>actorId</c> is the Admin, recorded in the audit details.</summary>
public partial class GrantService(DoormanDbContext db, AuditWriter audit, IOpenIddictApplicationManager apps,
    IOpenIddictAuthorizationManager authorizations, IOpenIddictTokenManager tokens, TimeProvider time)
{
    /// <summary>Registers an App. Returns the client secret (shown once, stored hashed), or null for a public client.</summary>
    public async Task<string?> CreateAppAsync(string clientId, string displayName, IEnumerable<string> redirectUris, bool confidential, string actorId, string? ip = null)
    {
        if (!ClientIdPattern().IsMatch(clientId ?? ""))
            throw new InvalidOperationException("Client ID must be 1-64 characters: letters, digits, '.', '_' or '-'.");
        if (await apps.FindByClientIdAsync(clientId) is not null) throw new InvalidOperationException($"App '{clientId}' already exists.");
        var d = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId, DisplayName = string.IsNullOrWhiteSpace(displayName) ? clientId : displayName,
            ClientType = confidential ? OpenIddictConstants.ClientTypes.Confidential : OpenIddictConstants.ClientTypes.Public,
            Permissions =
            {
                OpenIddictConstants.Permissions.Endpoints.Authorization, OpenIddictConstants.Permissions.Endpoints.Token,
                OpenIddictConstants.Permissions.GrantTypes.AuthorizationCode, OpenIddictConstants.Permissions.GrantTypes.RefreshToken,
                OpenIddictConstants.Permissions.ResponseTypes.Code, OpenIddictConstants.Permissions.Scopes.Profile, "scp:offline_access",
            },
        };
        foreach (var u in redirectUris)
            d.RedirectUris.Add(Uri.TryCreate(u, UriKind.Absolute, out var uri) && uri.Fragment.Length == 0
                && (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback))
                ? uri : throw new InvalidOperationException($"'{u}' is not an absolute https URI (http only on localhost, no fragment)."));
        if (d.RedirectUris.Count == 0) throw new InvalidOperationException("At least one redirect URI is required.");
        var secret = confidential ? NewSecret() : null;
        d.ClientSecret = secret;
        try { await apps.CreateAsync(d); }
        catch (Exception e) when (e is OpenIddictExceptions.ValidationException or DbUpdateException)
        { throw new InvalidOperationException($"App '{clientId}' couldn't be created: {e.Message}"); }
        await audit.WriteAsync("app.created", appId: clientId, ip: ip, details: new { confidential, actorId });
        return secret;
    }

    /// <summary>Replaces the client secret of a confidential App and returns the new one (shown once).</summary>
    public async Task<string> RenewSecretAsync(string appId, string actorId, string? ip = null)
    {
        var app = await apps.FindByClientIdAsync(appId) ?? throw new InvalidOperationException($"App '{appId}' doesn't exist.");
        if (!await apps.HasClientTypeAsync(app, OpenIddictConstants.ClientTypes.Confidential))
            throw new InvalidOperationException("Public clients have no secret.");
        var secret = NewSecret();
        await apps.UpdateAsync(app, secret);
        await audit.WriteAsync("app.secret.renewed", appId: appId, ip: ip, details: new { actorId });
        return secret;
    }

    [System.Text.RegularExpressions.GeneratedRegex("^[A-Za-z0-9._-]{1,64}$")]
    private static partial System.Text.RegularExpressions.Regex ClientIdPattern();

    private static string NewSecret() => Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));

    public async Task CreateRoleAsync(string appId, string name, string actorId, string? ip = null)
    {
        if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("Role name is required.", nameof(name));
        if (await apps.FindByClientIdAsync(appId) is null) throw new InvalidOperationException($"App '{appId}' doesn't exist.");
        if (await db.AppRoles.AnyAsync(r => r.AppId == appId && r.Name == name))
            throw new InvalidOperationException($"Role '{name}' already exists.");
        db.AppRoles.Add(new AppRole { AppId = appId, Name = name });
        await db.SaveChangesAsync();
        await audit.WriteAsync("role.created", appId: appId, ip: ip, details: new { role = name, actorId });
    }

    public async Task DeleteRoleAsync(string appId, string name, string actorId, string? ip = null)
    {
        if (await db.Grants.AnyAsync(g => g.AppId == appId && g.Role == name))
            throw new InvalidOperationException($"Role '{name}' is still granted to users.");
        var now = time.GetUtcNow().UtcDateTime;
        if (await db.Invites.AnyAsync(i => i.UsedAt == null && i.RevokedAt == null && i.Expires > now
                && i.Grants.Any(g => g.AppId == appId && g.Role == name)))
            throw new InvalidOperationException($"Role '{name}' is still carried by an Invite.");
        if (await db.AppRoles.Where(r => r.AppId == appId && r.Name == name).ExecuteDeleteAsync() == 0)
            throw new InvalidOperationException($"Role '{name}' doesn't exist in App '{appId}'.");
        await audit.WriteAsync("role.deleted", appId: appId, ip: ip, details: new { role = name, actorId });
    }

    /// <summary>Adds the Grant or changes its Role. A changed Role reaches the App on its next refresh.</summary>
    public async Task SetGrantAsync(string userId, string appId, string role, string actorId, string? ip = null)
    {
        if (!await db.AppRoles.AnyAsync(r => r.AppId == appId && r.Name == role))
            throw new InvalidOperationException($"Role '{role}' doesn't exist in App '{appId}'.");
        if (!await db.Users.AnyAsync(u => u.Id == userId)) throw new InvalidOperationException($"User '{userId}' doesn't exist.");
        var grant = await db.Grants.FindAsync(userId, appId);
        var previous = grant?.Role;
        if (grant is null) db.Grants.Add(new Grant { UserId = userId, AppId = appId, Role = role });
        else if (grant.Role == role) return;
        else grant.Role = role;
        await db.SaveChangesAsync();
        await audit.WriteAsync(previous is null ? "grant.added" : "grant.changed", userId, appId, ip,
            details: new { role, previous, actorId });
    }

    public async Task RemoveGrantAsync(string userId, string appId, string actorId, string? ip = null)
    {
        if (await db.Grants.Where(g => g.UserId == userId && g.AppId == appId).ExecuteDeleteAsync() == 0) return;
        var app = await apps.FindByClientIdAsync(appId);
        if (app is not null)
        {
            await foreach (var a in authorizations.FindAsync(userId, (await apps.GetIdAsync(app))!, null, null, null))
            {
                await tokens.RevokeByAuthorizationIdAsync((await authorizations.GetIdAsync(a))!);
                await authorizations.TryRevokeAsync(a);
            }
        }
        await audit.WriteAsync("grant.removed", userId, appId, ip, details: new { actorId });
    }

    /// <summary>Deletes the App with its Grants, Roles and Invite Grants and revokes all of its tokens.</summary>
    public async Task<int> DeleteAppAsync(string appId, string actorId, string? ip = null)
    {
        var app = await apps.FindByClientIdAsync(appId) ?? throw new InvalidOperationException($"App '{appId}' doesn't exist.");
        var id = (await apps.GetIdAsync(app))!;
        await tokens.RevokeByApplicationIdAsync(id);
        await authorizations.RevokeByApplicationIdAsync(id);
        var affected = await db.Grants.Where(g => g.AppId == appId).ExecuteDeleteAsync();
        await db.InviteGrants.Where(g => g.AppId == appId).ExecuteDeleteAsync();
        await db.AppRoles.Where(r => r.AppId == appId).ExecuteDeleteAsync();
        await apps.DeleteAsync(app);
        await audit.WriteAsync("app.deleted", appId: appId, ip: ip, details: new { grantsRemoved = affected, actorId });
        return affected;
    }
}
