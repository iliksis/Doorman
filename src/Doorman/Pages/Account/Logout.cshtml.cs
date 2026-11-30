using System.Security.Claims;
using Doorman.Audit;
using Doorman.Identity;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Doorman.Pages.Account;

public class LogoutModel(SessionService sessions, AuditWriter audit) : PageModel
{
    public IActionResult OnGet() => RedirectToPage("/Index");

    public async Task<IActionResult> OnPostAsync()
    {
        if (User.FindFirstValue(AuthSetup.SessionClaim) is { } sid)
            await sessions.RevokeAsync(sid);
        await audit.WriteAsync("sign-out", User.FindFirstValue(ClaimTypes.NameIdentifier), ip: HttpContext.ClientIp());
        await HttpContext.SignOutAsync(AuthSetup.Scheme);
        return RedirectToPage("/Account/Login");
    }
}
