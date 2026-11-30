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

    /// <summary>True while the Session is live; bumps last-seen at most every 5 minutes.</summary>
    public async Task<bool> ValidateAsync(string sessionId)
    {
        var row = await db.UserSessions.Where(x => x.Id == sessionId)
            .Select(x => new { S = x, Deactivated = db.Users.Where(u => u.Id == x.UserId).Select(u => u.IsDeactivated).FirstOrDefault() })
            .FirstOrDefaultAsync();
        var s = row?.S;
        if (s is null || s.RevokedAt is not null || row!.Deactivated) return false;
        var now = time.GetUtcNow().UtcDateTime;
        if (now - s.LastSeen > MaxInactivity || now - s.Created > MaxAge) return false;
        if (now - s.LastSeen > LastSeenInterval)
        {
            s.LastSeen = now;
            await db.SaveChangesAsync();
        }
        return true;
    }

    public async Task RevokeAsync(string sessionId)
    {
        var s = await db.UserSessions.FindAsync(sessionId);
        if (s is null || s.RevokedAt is not null) return;
        s.RevokedAt = time.GetUtcNow().UtcDateTime;
        await db.SaveChangesAsync();
    }

    public async Task RevokeAllAsync(string userId)
    {
        var now = time.GetUtcNow().UtcDateTime;
        await db.UserSessions.Where(s => s.UserId == userId && s.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now));
    }
}
