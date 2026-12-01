using System.Security.Claims;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace Doorman.Pages;

public class IndexModel(SessionService sessions, DoormanDbContext db, IAuthorizationService auth, TimeProvider time) : PageModel
{
    public int SessionCount { get; private set; }
    public DateTime? SignedInSince { get; private set; }
    /// <summary>Failed logins in the last 24 hours; null unless the user is an admin.</summary>
    public int? FailedLogins { get; private set; }

    public async Task OnGetAsync()
    {
        var live = await sessions.LiveForUserAsync(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        SessionCount = live.Count;
        SignedInSince = live.FirstOrDefault(s => s.Id == User.FindFirstValue(AuthSetup.SessionClaim))?.Created;

        if (!(await auth.AuthorizeAsync(User, null, AuthSetup.AdminPolicy)).Succeeded) return;
        var since = time.GetUtcNow().UtcDateTime.AddHours(-24);
        FailedLogins = await db.AuditEvents.CountAsync(e => e.EventType == "login.failed" && e.Timestamp >= since);
    }
}
