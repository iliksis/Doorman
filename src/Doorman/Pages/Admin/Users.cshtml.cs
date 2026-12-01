using System.Security.Claims;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace Doorman.Pages.Admin;

[Authorize(Policy = AuthSetup.AdminPolicy)]
public class UsersModel(DoormanDbContext db, UserAdminService admin) : PageModel
{
    public List<DoormanUser> Users { get; private set; } = [];
    [TempData] public string? Error { get; set; }

    private string ActorId => User.FindFirstValue(ClaimTypes.NameIdentifier)!;

    public async Task OnGetAsync() => Users = await db.Users.OrderBy(u => u.UserName).ToListAsync();

    public Task<IActionResult> OnPostDeactivateAsync(string id, bool deactivated) => Run(() => admin.SetDeactivatedAsync(id, deactivated, ActorId));
    public Task<IActionResult> OnPostAdminAsync(string id, bool isAdmin) => Run(() => admin.SetAdminAsync(id, isAdmin, ActorId));

    private async Task<IActionResult> Run(Func<Task> action)
    {
        try { await action(); }
        catch (InvalidOperationException e) { Error = e.Message; }
        return RedirectToPage();
    }
}
