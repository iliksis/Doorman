using System.Security.Claims;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace Doorman.Pages;

public class IndexModel(SessionService sessions, DoormanDbContext db, IAuthorizationService auth, TimeProvider time,
    IOpenIddictApplicationManager apps) : PageModel
{
    public int SessionCount { get; private set; }
    public DateTime? SignedInSince { get; private set; }
    public bool IsAdmin { get; private set; }
    // The rest is only filled for admins.
    public int Users { get; private set; }
    public int Deactivated { get; private set; }
    public long Apps { get; private set; }
    public int LiveSessions { get; private set; }
    /// <summary>Failed logins in the last 24 hours, and in the 24 hours before that.</summary>
    public int FailedLogins { get; private set; }
    public int FailedBefore { get; private set; }

    public async Task OnGetAsync()
    {
        var live = await sessions.LiveForUserAsync(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        SessionCount = live.Count;
        SignedInSince = live.FirstOrDefault(s => s.Id == User.FindFirstValue(AuthSetup.SessionClaim))?.Created;

        IsAdmin = (await auth.AuthorizeAsync(User, null, AuthSetup.AdminPolicy)).Succeeded;
        if (!IsAdmin) return;
        var now = time.GetUtcNow().UtcDateTime;
        Users = await db.Users.CountAsync();
        Deactivated = await db.Users.CountAsync(u => u.IsDeactivated);
        Apps = await apps.CountAsync();
        LiveSessions = await db.UserSessions.CountAsync(s => s.RevokedAt == null
            && s.LastSeen >= now - SessionService.MaxInactivity && s.Created >= now - SessionService.MaxAge);
        var day = now.AddHours(-24);
        FailedLogins = await db.AuditEvents.CountAsync(e => e.EventType == "login.failed" && e.Timestamp >= day);
        FailedBefore = await db.AuditEvents.CountAsync(e => e.EventType == "login.failed" && e.Timestamp >= day.AddHours(-24) && e.Timestamp < day);
    }
}
