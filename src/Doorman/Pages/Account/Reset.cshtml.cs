using Doorman.Audit;
using Doorman.Identity;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Doorman.Pages.Account;

[AllowAnonymous]
public class ResetModel(UserManager<DoormanUser> users, SessionService sessions, AuditWriter audit) : PageModel
{
    [BindProperty(SupportsGet = true)] public string UserId { get; set; } = "";
    [BindProperty(SupportsGet = true)] public string Token { get; set; } = "";
    [BindProperty] public string Password { get; set; } = "";

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await users.FindByIdAsync(UserId);
        // Same message for unknown/deactivated user, bad token and used/expired token.
        var result = user is null || user.IsDeactivated ? IdentityResult.Failed(users.ErrorDescriber.InvalidToken())
            : await users.ResetPasswordAsync(user, Token, Password); // rotates the security stamp: single use
        if (!result.Succeeded)
        {
            foreach (var e in result.Errors)
                ModelState.AddModelError("", e.Code == nameof(IdentityErrorDescriber.InvalidToken)
                    ? "Der Link ist ungültig oder abgelaufen."
                    : e.Code == nameof(IdentityErrorDescriber.PasswordTooShort)
                        ? "Das Passwort muss mindestens 12 Zeichen lang sein." : e.Description);
            Password = "";
            return Page();
        }

        // Sessions first: the password has already changed, so kill old Sessions before anything else can throw.
        await sessions.RevokeAllAsync(user!.Id, SessionEndReason.PasswordReset, "user", null, HttpContext.ClientIp());
        await users.SetLockoutEndDateAsync(user, null);
        await users.ResetAccessFailedCountAsync(user);
        await audit.WriteAsync("reset.completed", user.Id, ip: HttpContext.ClientIp());
        return RedirectToPage("/Account/Login");
    }
}
