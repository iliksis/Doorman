using Doorman.Data;
using Microsoft.EntityFrameworkCore;

namespace Doorman.Identity;

public class SessionService(DoormanDbContext db, TimeProvider time)
{
    public static readonly TimeSpan MaxInactivity = TimeSpan.FromDays(14);
    public static readonly TimeSpan MaxAge = TimeSpan.FromDays(30);
    public static readonly TimeSpan LastSeenInterval = TimeSpan.FromMinutes(5);

    public async Task<UserSession> CreateAsync(string userId, string? ip, string? userAgent)
    {
        var now = time.GetUtcNow().UtcDateTime;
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
        var row = await db.UserSessions.Where(x => x.Id == sessionId)
            .Select(x => new { S = x, Deactivated = db.Users.Where(u => u.Id == x.UserId).Select(u => u.IsDeactivated).FirstOrDefault() })
            .FirstOrDefaultAsync();
        var s = row?.S;
        if (s is null) return "session not found";
        if (s.RevokedAt is not null) return "session revoked";
        if (row!.Deactivated) return "user deactivated";
        var now = time.GetUtcNow().UtcDateTime;
        if (now - s.LastSeen > MaxInactivity || now - s.Created > MaxAge) return "session expired";
        if (now - s.LastSeen > LastSeenInterval)
        {
            s.LastSeen = now;
            await db.SaveChangesAsync();
        }
        return null;
    }

    public async Task RevokeAsync(string sessionId)
    {
        var s = await db.UserSessions.FindAsync(sessionId);
        if (s is null || s.RevokedAt is not null) return;
        s.RevokedAt = time.GetUtcNow().UtcDateTime;
        await db.SaveChangesAsync();
    }

    /// <summary>Ends all of the user's live Sessions except one; returns how many.</summary>
    public async Task<int> RevokeOthersAsync(string userId, string keepSessionId)
    {
        var now = time.GetUtcNow().UtcDateTime;
        return await db.UserSessions.Where(x => x.UserId == userId && x.Id != keepSessionId && x.RevokedAt == null)
            .ExecuteUpdateAsync(x => x.SetProperty(y => y.RevokedAt, now));
    }

    /// <summary>The user's live Sessions, newest first.</summary>
    public async Task<List<UserSession>> LiveForUserAsync(string userId)
    {
        var rows = await db.UserSessions.Where(x => x.UserId == userId && x.RevokedAt == null).ToListAsync();
        var now = time.GetUtcNow().UtcDateTime;
        return rows.Where(x => now - x.LastSeen <= MaxInactivity && now - x.Created <= MaxAge)
            .OrderByDescending(x => x.Created).ToList();
    }

    /// <summary>All live Sessions across users; same rule as <see cref="LiveForUserAsync"/>.</summary>
    public async Task<int> CountLiveAsync()
    {
        var now = time.GetUtcNow().UtcDateTime;
        var idle = now - MaxInactivity;
        var age = now - MaxAge;
        return await db.UserSessions.CountAsync(x => x.RevokedAt == null && x.LastSeen >= idle && x.Created >= age);
    }

    public async Task RevokeAllAsync(string userId)
    {
        var now = time.GetUtcNow().UtcDateTime;
        await db.UserSessions.Where(s => s.UserId == userId && s.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now));
    }
}
