using Doorman.Data;
using Microsoft.EntityFrameworkCore;

namespace Doorman.Identity;

/// <summary>
/// Whether a user may get tokens for an App (spec §3): the Session behind the request must be live and a Grant must exist.
/// The same rule for authorize, code exchange and refresh.
/// </summary>
public class AppAccess(DoormanDbContext db, SessionService sessions)
{
    /// <summary>The user's Role in the App, or why there is none. Checking a live Session bumps its last-seen.</summary>
    public async Task<(string? Role, string? Rejection)> CheckAsync(string? userId, string? sessionId, string appId)
    {
        if (sessionId is null) return (null, "session missing");
        if (await sessions.RejectionAsync(sessionId) is { } reason) return (null, reason);
        var role = await db.Grants.Where(g => g.UserId == userId && g.AppId == appId).Select(g => g.Role).FirstOrDefaultAsync();
        return role is null ? (null, GrantMissing) : (role, null);
    }

    public const string GrantMissing = "grant removed";
}
