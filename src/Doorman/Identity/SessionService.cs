using System.Linq.Expressions;
using System.Security.Claims;
using System.Text.Json;
using Doorman.Audit;
using Doorman.Data;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;

namespace Doorman.Identity;

/// <summary>Why a Session ended; recorded as the <c>reason</c> of a <c>session.revoked</c> audit event.</summary>
public enum SessionEndReason { SignOut, Replaced, RevokedByUser, PasswordChanged, PasswordReset, Deactivated, RevokedByAdmin }

/// <summary>
/// Owns a Session's whole life (ADR 0001): creating it, the one live rule, and ending it.
/// Every revoke that ends at least one Session writes one <c>session.revoked</c> audit event.
/// </summary>
public class SessionService(DoormanDbContext db, TimeProvider time, AuditWriter audit)
{
    public static readonly TimeSpan MaxInactivity = TimeSpan.FromDays(14);
    public static readonly TimeSpan MaxAge = TimeSpan.FromDays(30);
    public static readonly TimeSpan LastSeenInterval = TimeSpan.FromMinutes(5);

    public async Task<UserSession> CreateAsync(string userId, string? ip, string? userAgent)
    {
        var now = Now;
        var s = new UserSession
        {
            Id = Guid.NewGuid().ToString("N"), UserId = userId, Created = now, LastSeen = now,
            Ip = ip, UserAgent = userAgent,
        };
        db.UserSessions.Add(s);
        await db.SaveChangesAsync();
        return s;
    }

    public async Task<bool> ValidateAsync(string sessionId) => await RejectionAsync(sessionId) is null;

    /// <summary>Null while the Session is live (bumping last-seen at most every 5 minutes), else why it isn't.</summary>
    public async Task<string?> RejectionAsync(string sessionId)
    {
        var now = Now;
        var row = await db.UserSessions.Where(x => x.Id == sessionId)
            .Select(x => new { S = x, Deactivated = db.Users.Where(u => u.Id == x.UserId).Select(u => u.IsDeactivated).FirstOrDefault() })
            .FirstOrDefaultAsync();
        var s = row?.S;
        if (s is null) return "session not found";
        if (s.RevokedAt is not null) return "session revoked";
        if (row!.Deactivated) return "user deactivated";
        var (idle, age) = Cutoffs(now);
        if (s.LastSeen < idle || s.Created < age) return "session expired";
        if (now - s.LastSeen > LastSeenInterval)
        {
            s.LastSeen = now;
            await db.SaveChangesAsync();
        }
        return null;
    }

    /// <summary>Ends one of the user's Sessions; a Session ID of another user changes nothing. True if it ended one.</summary>
    public async Task<bool> RevokeAsync(string userId, string sessionId, SessionEndReason reason, string by, string? actorId, string? ip)
    {
        var count = await RevokeWhere(x => x.UserId == userId && x.Id == sessionId);
        await AuditAsync(userId, count, reason, by, actorId, ip, sessionId);
        return count > 0;
    }

    /// <summary>Ends all of the user's Sessions except one; returns how many.</summary>
    public async Task<int> RevokeOthersAsync(string userId, string keepSessionId, SessionEndReason reason, string by, string? actorId, string? ip)
    {
        var count = await RevokeWhere(x => x.UserId == userId && x.Id != keepSessionId);
        await AuditAsync(userId, count, reason, by, actorId, ip);
        return count;
    }

    /// <summary>Ends all of the user's Sessions; returns how many.</summary>
    public async Task<int> RevokeAllAsync(string userId, SessionEndReason reason, string by, string? actorId, string? ip)
    {
        var count = await RevokeWhere(x => x.UserId == userId);
        await AuditAsync(userId, count, reason, by, actorId, ip);
        return count;
    }

    /// <summary>Signs <paramref name="user"/> out of Doorman: audits <c>sign-out</c>, ends the cookie's Session and clears the cookie.</summary>
    public async Task SignOutAsync(HttpContext ctx, ClaimsPrincipal user)
    {
        var userId = user.FindFirstValue(ClaimTypes.NameIdentifier);
        var ip = ctx.ClientIp();
        await audit.WriteAsync("sign-out", userId, ip: ip);
        if (userId is not null && user.FindFirstValue(AuthSetup.SessionClaim) is { } sid)
            await RevokeAsync(userId, sid, SessionEndReason.SignOut, "user", null, ip);
        await ctx.SignOutAsync(AuthSetup.Scheme);
    }

    /// <summary>The user's live Sessions, newest first.</summary>
    public Task<List<UserSession>> LiveForUserAsync(string userId) =>
        db.UserSessions.Where(x => x.UserId == userId).Where(IsLive(Now)).OrderByDescending(x => x.Created).ToListAsync();

    /// <summary>All live Sessions across users.</summary>
    public Task<int> CountLiveAsync() => db.UserSessions.CountAsync(IsLive(Now));

    /// <summary>Deletes every Session that is no longer live (revoked or expired); returns how many.</summary>
    public Task<int> DeleteEndedAsync(CancellationToken ct = default)
    {
        var live = IsLive(Now);
        return db.UserSessions.Where(Expression.Lambda<Func<UserSession, bool>>(Expression.Not(live.Body), live.Parameters))
            .ExecuteDeleteAsync(ct);
    }

    private DateTime Now => time.GetUtcNow().UtcDateTime;

    // The one lifetime rule (ADR 0001): idle for at most 14 days, 30 days old at most.
    private static (DateTime Idle, DateTime Age) Cutoffs(DateTime now) => (now - MaxInactivity, now - MaxAge);

    private static Expression<Func<UserSession, bool>> IsLive(DateTime now)
    {
        var (idle, age) = Cutoffs(now);
        return x => x.RevokedAt == null && x.LastSeen >= idle && x.Created >= age;
    }

    private Task<int> RevokeWhere(Expression<Func<UserSession, bool>> match)
    {
        var now = Now;
        return db.UserSessions.Where(match).Where(x => x.RevokedAt == null)
            .ExecuteUpdateAsync(x => x.SetProperty(y => y.RevokedAt, now));
    }

    private async Task AuditAsync(string userId, int count, SessionEndReason reason, string by, string? actorId, string? ip, string? sessionId = null)
    {
        if (count == 0) return;
        await audit.WriteAsync("session.revoked", userId, ip: ip, details: new
        {
            reason = JsonNamingPolicy.KebabCaseLower.ConvertName(reason.ToString()), by, actorId, count, sessionId,
        });
    }
}
