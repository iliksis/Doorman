using Doorman.Identity;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Doorman.Pages.Account;

[AllowAnonymous]
public class RegisterModel(InviteService invites) : PageModel
{
    [BindProperty(SupportsGet = true)] public string Code { get; set; } = "";
    [BindProperty] public string Username { get; set; } = "";
    [BindProperty] public string Password { get; set; } = "";
    public IReadOnlyList<string> Errors { get; private set; } = [];
    public bool CodeUsable { get; private set; }

    public async Task OnGetAsync() => CodeUsable = await invites.IsOpenAsync(Code);

    public async Task<IActionResult> OnPostAsync()
    {
        Errors = await invites.RedeemAsync(Code, Username, Password, HttpContext.ClientIp());
        if (Errors.Count == 0) return RedirectToPage("/Account/Login");
        Password = "";
        CodeUsable = await invites.IsOpenAsync(Code);
        return Page();
    }
}
