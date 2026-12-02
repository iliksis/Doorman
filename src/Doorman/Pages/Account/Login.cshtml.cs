using System.Security.Claims;
using Doorman.Audit;
using Doorman.Identity;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Doorman.Pages.Account;

[AllowAnonymous]
public class LoginModel(UserManager<DoormanUser> users, SignInManager<DoormanUser> signIn,
    SessionService sessions, AuditWriter audit, IPasswordHasher<DoormanUser> hasher) : PageModel
{
    [BindProperty] public string Username { get; set; } = "";
    [BindProperty] public string Password { get; set; } = "";
    [BindProperty(SupportsGet = true)] public string? ReturnUrl { get; set; }
    public bool Error { get; private set; }

    public async Task<IActionResult> OnPostAsync()
    {
        var ip = HttpContext.ClientIp();
        var user = await users.FindByNameAsync(Username);
        if (user is null)
        {
            Burn();
            // Unknown username: record "unknown user" without the typed text.
            await audit.WriteAsync("login.failed", ip: ip, details: new { reason = "unknown user" });
            return Fail();
        }
        if (user.IsDeactivated)
        {
            Burn();
            await audit.WriteAsync("login.failed", user.Id, ip: ip, details: new { reason = "deactivated" });
            return Fail();
        }

        var result = await signIn.CheckPasswordSignInAsync(user, Password, lockoutOnFailure: true);
        if (!result.Succeeded)
        {
            await audit.WriteAsync(result.IsLockedOut ? "login.lockout" : "login.failed", user.Id, ip: ip);
            return Fail();
        }

        // Replace, don't stack: revoke the Session behind any cookie we're about to overwrite.
        if (User.FindFirstValue(AuthSetup.SessionClaim) is { } oldSid && User.FindFirstValue(ClaimTypes.NameIdentifier) is { } oldUser)
            await sessions.RevokeAsync(oldUser, oldSid, SessionEndReason.Replaced, "user", null, ip);

        var session = await sessions.CreateAsync(user.Id, ip, Truncate(Request.Headers.UserAgent.ToString(), 256));
        var principal = await signIn.CreateUserPrincipalAsync(user);
        ((ClaimsIdentity)principal.Identity!).AddClaim(new Claim(AuthSetup.SessionClaim, session.Id));
        // Persistent on purpose: ADR 0001's 14-day sliding Session must survive browser restarts. Not "remember me" (spec §3 has no such option); the server-side Session enforces the real lifetime.
        await HttpContext.SignInAsync(AuthSetup.Scheme, principal, new AuthenticationProperties { IsPersistent = true });
        await audit.WriteAsync("login.succeeded", user.Id, ip: ip);
        return LocalRedirect(Url.IsLocalUrl(ReturnUrl) ? ReturnUrl! : "/");
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max];

    // Same hashing cost as a real attempt, so response time doesn't reveal which usernames exist.
    private void Burn() => hasher.HashPassword(new DoormanUser(), Password);

    private PageResult Fail()
    {
        Error = true;
        Password = "";
        return Page();
    }
}
