using Doorman.Audit;
using Doorman.Data;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace Doorman.Identity;

/// <summary>Roles, Grants and App deletion for the admin UI. <c>actorId</c> is the Admin, recorded in the audit details.</summary>
public class GrantService(DoormanDbContext db, AuditWriter audit, IOpenIddictApplicationManager apps,
    IOpenIddictAuthorizationManager authorizations, IOpenIddictTokenManager tokens)
{
    /// <summary>Registers an App. Returns the client secret (shown once, stored hashed), or null for a public client.</summary>
    public async Task<string?> CreateAppAsync(string clientId, string displayName, IEnumerable<string> redirectUris, bool confidential, string actorId)
    {
        if (string.IsNullOrWhiteSpace(clientId)) throw new ArgumentException("Client ID is required.", nameof(clientId));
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
            d.RedirectUris.Add(Uri.TryCreate(u, UriKind.Absolute, out var uri) ? uri : throw new InvalidOperationException($"'{u}' is not an absolute URI."));
        if (d.RedirectUris.Count == 0) throw new InvalidOperationException("At least one redirect URI is required.");
        var secret = confidential ? NewSecret() : null;
        d.ClientSecret = secret;
        await apps.CreateAsync(d);
        await audit.WriteAsync("app.created", appId: clientId, details: new { confidential, actorId });
        return secret;
    }

    /// <summary>Replaces the client secret of a confidential App and returns the new one (shown once).</summary>
    public async Task<string> RenewSecretAsync(string appId, string actorId)
    {
        var app = await apps.FindByClientIdAsync(appId) ?? throw new InvalidOperationException($"App '{appId}' doesn't exist.");
        if (!await apps.HasClientTypeAsync(app, OpenIddictConstants.ClientTypes.Confidential))
            throw new InvalidOperationException("Public clients have no secret.");
        var secret = NewSecret();
        await apps.UpdateAsync(app, secret);
        await audit.WriteAsync("app.secret.renewed", appId: appId, details: new { actorId });
        return secret;
    }

    private static string NewSecret() => Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));

    public async Task CreateRoleAsync(string appId, string name, string actorId)
    {
        if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("Role name is required.", nameof(name));
        if (await apps.FindByClientIdAsync(appId) is null) throw new InvalidOperationException($"App '{appId}' doesn't exist.");
        if (await db.AppRoles.AnyAsync(r => r.AppId == appId && r.Name == name))
            throw new InvalidOperationException($"Role '{name}' already exists.");
        db.AppRoles.Add(new AppRole { AppId = appId, Name = name });
        await db.SaveChangesAsync();
        await audit.WriteAsync("role.created", appId: appId, details: new { role = name, actorId });
    }

    public async Task DeleteRoleAsync(string appId, string name, string actorId)
    {
        if (await db.Grants.AnyAsync(g => g.AppId == appId && g.Role == name))
            throw new InvalidOperationException($"Role '{name}' is still granted to users.");
        // Open Invites will block this too once they exist (#20).
        if (await db.AppRoles.Where(r => r.AppId == appId && r.Name == name).ExecuteDeleteAsync() == 0)
            throw new InvalidOperationException($"Role '{name}' doesn't exist in App '{appId}'.");
        await audit.WriteAsync("role.deleted", appId: appId, details: new { role = name, actorId });
    }

    /// <summary>Adds the Grant or changes its Role. A changed Role reaches the App on its next refresh.</summary>
    public async Task SetGrantAsync(string userId, string appId, string role, string actorId)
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
        await audit.WriteAsync(previous is null ? "grant.added" : "grant.changed", userId, appId,
            details: new { role, previous, actorId });
    }

    public async Task RemoveGrantAsync(string userId, string appId, string actorId)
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
        await audit.WriteAsync("grant.removed", userId, appId, details: new { actorId });
    }

    /// <summary>Deletes the App with its Grants and Roles and revokes all of its tokens. Invite Grants follow with Invites (#20).</summary>
    public async Task<int> DeleteAppAsync(string appId, string actorId)
    {
        var app = await apps.FindByClientIdAsync(appId) ?? throw new InvalidOperationException($"App '{appId}' doesn't exist.");
        var id = (await apps.GetIdAsync(app))!;
        await tokens.RevokeByApplicationIdAsync(id);
        await authorizations.RevokeByApplicationIdAsync(id);
        var affected = await db.Grants.Where(g => g.AppId == appId).ExecuteDeleteAsync();
        await db.AppRoles.Where(r => r.AppId == appId).ExecuteDeleteAsync();
        await apps.DeleteAsync(app);
        await audit.WriteAsync("app.deleted", appId: appId, details: new { grantsRemoved = affected, actorId });
        return affected;
    }
}
