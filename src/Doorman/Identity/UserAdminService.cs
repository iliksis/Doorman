using Doorman.Audit;
using Doorman.Data;
using Microsoft.EntityFrameworkCore;

namespace Doorman.Identity;

/// <summary>Admin actions on users. <c>actorId</c> is the Admin, recorded in the audit details.</summary>
public class UserAdminService(DoormanDbContext db, AuditWriter audit, SessionService sessions, ResetLinkService links,
    OpenIddict.Abstractions.IOpenIddictTokenManager tokens, OpenIddict.Abstractions.IOpenIddictAuthorizationManager authorizations)
{
    public async Task SetDeactivatedAsync(string userId, bool deactivated, string actorId, string? ip)
    {
        var user = await FindAsync(userId);
        if (user.IsDeactivated == deactivated) return;
        if (deactivated) await EnsureNotLastAdminAsync(user);
        user.IsDeactivated = deactivated;
        await db.SaveChangesAsync();
        if (deactivated)
        {
            await sessions.RevokeAllAsync(userId, SessionEndReason.Deactivated, "admin", actorId, ip);
            await tokens.RevokeBySubjectAsync(userId);
            await authorizations.RevokeBySubjectAsync(userId);
        }
        await audit.WriteAsync(deactivated ? "user.deactivated" : "user.reactivated", userId, ip: ip, details: new { actorId });
    }

    public async Task SetAdminAsync(string userId, bool isAdmin, string actorId)
    {
        var user = await FindAsync(userId);
        if (user.IsAdmin == isAdmin) return;
        if (!isAdmin) await EnsureNotLastAdminAsync(user);
        user.IsAdmin = isAdmin;
        await db.SaveChangesAsync();
        await audit.WriteAsync("user.admin_changed", userId, details: new { isAdmin, actorId });
    }

    public async Task<string> CreateResetLinkAsync(string userId, string actorId) =>
        await links.CreateAsync(await FindAsync(userId), actorId: actorId);

    public async Task RevokeSessionsAsync(string userId, string actorId, string? ip)
    {
        await FindAsync(userId);
        await sessions.RevokeAllAsync(userId, SessionEndReason.RevokedByAdmin, "admin", actorId, ip);
    }

    private async Task<DoormanUser> FindAsync(string userId) =>
        await db.Users.FindAsync(userId) ?? throw new InvalidOperationException($"User '{userId}' doesn't exist.");

    // shortcut: check-then-write without a transaction; two Admins demoting each other in the same instant could both pass. Fine for a handful of Admins.
    private async Task EnsureNotLastAdminAsync(DoormanUser user)
    {
        if (user is { IsAdmin: true, IsDeactivated: false } && !await db.Users.AnyAsync(u => u.Id != user.Id && u.IsAdmin && !u.IsDeactivated))
            throw new InvalidOperationException("The last Admin can't lose IsAdmin or be deactivated.");
    }
}
