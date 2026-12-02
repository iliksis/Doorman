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
    [BindProperty(SupportsGet = true)] public string? Q { get; set; }
    /// <summary>"admin", "off" or (default) everyone.</summary>
    [BindProperty(SupportsGet = true)] public string? Filter { get; set; }

    public IEnumerable<DoormanUser> Visible => Users.Where(u =>
        (string.IsNullOrWhiteSpace(Q) || (u.UserName ?? "").Contains(Q.Trim(), StringComparison.OrdinalIgnoreCase))
        && Filter switch { "admin" => u.IsAdmin, "off" => u.IsDeactivated, _ => true });

    private string ActorId => User.FindFirstValue(ClaimTypes.NameIdentifier)!;

    public async Task OnGetAsync() => Users = await db.Users.OrderBy(u => u.UserName).ToListAsync();

    public Task<IActionResult> OnPostDeactivateAsync(string id, bool deactivated) => Run(() => admin.SetDeactivatedAsync(id, deactivated, ActorId, HttpContext.ClientIp()));
    public Task<IActionResult> OnPostAdminAsync(string id, bool isAdmin) => Run(() => admin.SetAdminAsync(id, isAdmin, ActorId));

    private async Task<IActionResult> Run(Func<Task> action)
    {
        try { await action(); }
        catch (InvalidOperationException e) { Error = e.Message; }
        return RedirectToPage(new { Q, Filter });
    }
}
