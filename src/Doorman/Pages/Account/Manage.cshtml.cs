using System.Security.Claims;
using Doorman.Audit;
using Doorman.Identity;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Doorman.Pages.Account;

public class ManageModel(UserManager<DoormanUser> users, SignInManager<DoormanUser> signIn, SessionService sessions, AuditWriter audit) : PageModel
{
    public List<UserSession> Sessions { get; private set; } = [];
    public string? CurrentSessionId => User.FindFirstValue(AuthSetup.SessionClaim);
    public string? Message { get; private set; }
    public List<string> Errors { get; } = [];
    /// <summary>Which tab opens: "sessions", "apps" or (default) the password form.</summary>
    [BindProperty(SupportsGet = true)] public string? Tab { get; set; }

    /// <summary>"Edge auf Windows" from a User-Agent string; the full string stays available as a tooltip.</summary>
    public static string Device(string? ua)
    {
        if (string.IsNullOrWhiteSpace(ua)) return "Unbekanntes Gerät";
        // Order matters: Edge and Opera also say Chrome, Chrome also says Safari, iPhones also say Mac OS X.
        var browser = ua.Contains("Edg/") ? "Edge" : ua.Contains("OPR/") ? "Opera" : ua.Contains("Firefox/") ? "Firefox"
            : ua.Contains("Chrome/") || ua.Contains("CriOS/") ? "Chrome" : ua.Contains("Safari/") ? "Safari" : null;
        var os = ua.Contains("Windows") ? "Windows" : ua.Contains("iPhone") || ua.Contains("iPad") ? "iOS" : ua.Contains("Android") ? "Android"
            : ua.Contains("Mac OS X") ? "macOS" : ua.Contains("Linux") ? "Linux" : null;
        return (browser, os) switch
        {
            (not null, not null) => $"{browser} auf {os}",
            (not null, null) => browser,
            (null, not null) => os,
            _ => "Unbekanntes Gerät",
        };
    }

    private string UserId => User.FindFirstValue(ClaimTypes.NameIdentifier)!;

    public async Task OnGetAsync() => Sessions = await sessions.LiveForUserAsync(UserId);

    public async Task<IActionResult> OnPostPasswordAsync(string? currentPassword, string? newPassword)
    {
        var user = await users.FindByIdAsync(UserId);
        if (user is null || CurrentSessionId is null) return Challenge();
        // Same lockout counting as the login page, so a stolen cookie can't guess the current password.
        var check = await signIn.CheckPasswordSignInAsync(user, currentPassword ?? "", lockoutOnFailure: true);
        if (!check.Succeeded)
        {
            await audit.WriteAsync(check.IsLockedOut ? "login.lockout" : "password.change.failed", user.Id, ip: HttpContext.ClientIp());
            Errors.Add(check.IsLockedOut ? "Konto vorübergehend gesperrt." : "Aktuelles Passwort ist falsch.");
            Sessions = await sessions.LiveForUserAsync(UserId);
            return Page();
        }
        var result = await users.ChangePasswordAsync(user, currentPassword!, newPassword ?? "");
        if (result.Succeeded)
        {
            var ended = await sessions.RevokeOthersAsync(user.Id, CurrentSessionId);
            await audit.WriteAsync("password.changed", user.Id, ip: HttpContext.ClientIp(), details: new { sessionsEnded = ended });
            Message = "Passwort geändert. Alle anderen Sitzungen wurden beendet.";
        }
        else Errors.AddRange(result.Errors.Select(e => e.Description));
        Sessions = await sessions.LiveForUserAsync(UserId);
        return Page();
    }

    public async Task<IActionResult> OnPostRevokeAsync(string id)
    {
        // Only the user's own Sessions: an id from someone else is ignored.
        if ((await sessions.LiveForUserAsync(UserId)).Any(s => s.Id == id))
        {
            await sessions.RevokeAsync(id);
            await audit.WriteAsync("session.revoked", UserId, ip: HttpContext.ClientIp(), details: new { sessionId = id, by = "user" });
        }
        return RedirectToPage(new { tab = "sessions" });
    }
}
