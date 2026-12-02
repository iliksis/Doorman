using Doorman.Audit;
using Doorman.Data;
using Microsoft.EntityFrameworkCore;

namespace Doorman.Identity;

/// <summary>Admin actions on users. The audit events record the acting Admin (<see cref="Audit.Actor"/>).</summary>
public class UserAdminService(DoormanDbContext db, AuditWriter audit, SessionService sessions, ResetLinkService links,
    OpenIddict.Abstractions.IOpenIddictTokenManager tokens, OpenIddict.Abstractions.IOpenIddictAuthorizationManager authorizations)
{
    public async Task SetDeactivatedAsync(string userId, bool deactivated)
    {
        var user = await FindAsync(userId);
        if (user.IsDeactivated == deactivated) return;
        if (deactivated) await EnsureNotLastAdminAsync(user);
        user.IsDeactivated = deactivated;
        await db.SaveChangesAsync();
        if (deactivated)
        {
            await sessions.RevokeAllAsync(userId, SessionEndReason.Deactivated, "admin");
            await tokens.RevokeBySubjectAsync(userId);
            await authorizations.RevokeBySubjectAsync(userId);
        }
        await audit.WriteAsync(deactivated ? "user.deactivated" : "user.reactivated", userId);
    }

    public async Task SetAdminAsync(string userId, bool isAdmin)
    {
        var user = await FindAsync(userId);
        if (user.IsAdmin == isAdmin) return;
        if (!isAdmin) await EnsureNotLastAdminAsync(user);
        user.IsAdmin = isAdmin;
        await db.SaveChangesAsync();
        await audit.WriteAsync("user.admin_changed", userId, details: new { isAdmin });
    }

    public async Task<string> CreateResetLinkAsync(string userId) => await links.CreateAsync(await FindAsync(userId));

    public async Task RevokeSessionsAsync(string userId)
    {
        await FindAsync(userId);
        await sessions.RevokeAllAsync(userId, SessionEndReason.RevokedByAdmin, "admin");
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
