using System.Security.Cryptography;
using System.Text;
using Doorman.Audit;
using Doorman.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace Doorman.Identity;

public class InviteService(DoormanDbContext db, UserManager<DoormanUser> users, AuditWriter audit, TimeProvider time)
{
    private static string Hash(string code) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(code)));

    /// <summary>Returns the code; it's never stored, so this is the only time it can be shown.</summary>
    public async Task<string> CreateAsync(IReadOnlyDictionary<string, string> rolePerApp, TimeSpan lifetime, string actorId)
    {
        foreach (var (appId, role) in rolePerApp)
            if (!await db.AppRoles.AnyAsync(r => r.AppId == appId && r.Name == role))
                throw new InvalidOperationException($"Role '{role}' doesn't exist in App '{appId}'.");
        var code = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).Replace('+', '-').Replace('/', '_').TrimEnd('=');
        var now = time.GetUtcNow().UtcDateTime;
        var invite = new Invite { Id = Guid.NewGuid().ToString("N"), CodeHash = Hash(code), Created = now, Expires = now + lifetime, CreatedBy = actorId };
        invite.Grants.AddRange(rolePerApp.Select(g => new InviteGrant { InviteId = invite.Id, AppId = g.Key, Role = g.Value }));
        db.Invites.Add(invite);
        await db.SaveChangesAsync();
        await audit.WriteAsync("invite.created", details: new { inviteId = invite.Id, grants = rolePerApp, expires = invite.Expires, actorId });
        return code;
    }

    public async Task RevokeAsync(string inviteId, string actorId)
    {
        var now = time.GetUtcNow().UtcDateTime;
        if (await db.Invites.Where(i => i.Id == inviteId && i.UsedAt == null && i.RevokedAt == null)
                .ExecuteUpdateAsync(s => s.SetProperty(i => i.RevokedAt, now)) == 0) return;
        await audit.WriteAsync("invite.revoked", details: new { inviteId, actorId });
    }

    /// <summary>True while the code can still be redeemed.</summary>
    public Task<bool> IsOpenAsync(string code)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var hash = Hash(code);
        return db.Invites.AnyAsync(i => i.CodeHash == hash && i.UsedAt == null && i.RevokedAt == null && i.Expires > now);
    }

    /// <summary>Creates the user, copies the Invite's Grants and marks it used, all in one transaction.
    /// Returns the errors instead (code not redeemable, or the user was rejected); nothing is written then.</summary>
    public async Task<IReadOnlyList<string>> RedeemAsync(string code, string username, string password, string? ip)
    {
        var now = time.GetUtcNow().UtcDateTime;
        var hash = Hash(code);
        await using var tx = await db.Database.BeginTransactionAsync();
        var id = await db.Invites.Where(i => i.CodeHash == hash).Select(i => i.Id).FirstOrDefaultAsync();
        // Atomic claim: of two concurrent redemptions only one updates a row.
        if (id is null || await db.Invites.Where(i => i.Id == id && i.UsedAt == null && i.RevokedAt == null && i.Expires > now)
                .ExecuteUpdateAsync(s => s.SetProperty(i => i.UsedAt, now)) == 0)
            return ["Der Einladungscode ist ungültig, abgelaufen oder bereits verwendet."];

        var user = new DoormanUser { UserName = username, DisplayName = username };
        var result = await users.CreateAsync(user, password);
        if (!result.Succeeded) return result.Errors.Select(e => e.Description).ToList(); // tx disposes uncommitted: rolled back

        var grants = await db.InviteGrants.Where(g => g.InviteId == id).ToListAsync();
        db.Grants.AddRange(grants.Select(g => new Grant { UserId = user.Id, AppId = g.AppId, Role = g.Role }));
        await db.Invites.Where(i => i.Id == id).ExecuteUpdateAsync(s => s.SetProperty(i => i.UsedBy, user.Id));
        await db.SaveChangesAsync();
        await tx.CommitAsync();
        await audit.WriteAsync("invite.redeemed", user.Id, ip: ip, details: new { inviteId = id });
        return [];
    }
}
