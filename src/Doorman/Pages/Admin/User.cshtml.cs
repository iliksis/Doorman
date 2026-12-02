using System.Security.Claims;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace Doorman.Pages.Admin;

[Authorize(Policy = AuthSetup.AdminPolicy)]
public class UserModel(DoormanDbContext db, GrantService grants, UserAdminService admin, SessionService sessions) : PageModel
{
    public DoormanUser? Subject { get; private set; }
    public List<Grant> Grants { get; private set; } = [];
    public List<AppRole> Roles { get; private set; } = [];
    public int LiveSessions { get; private set; }
    /// <summary>Shown once: only the POST response carries it.</summary>
    public string? ResetLink { get; private set; }
    [TempData] public string? Error { get; set; }

    private string ActorId => User.FindFirstValue(ClaimTypes.NameIdentifier)!;

    public async Task<IActionResult> OnGetAsync(string id) => await Load(id) ? Page() : NotFound();

    public async Task<IActionResult> OnPostGrantAsync(string id, string appId, string role)
    {
        try { await grants.SetGrantAsync(id, appId, role, ActorId); }
        catch (InvalidOperationException e) { Error = e.Message; }
        return RedirectToPage(new { id });
    }

    public async Task<IActionResult> OnPostRemoveGrantAsync(string id, string appId)
    {
        await grants.RemoveGrantAsync(id, appId, ActorId);
        return RedirectToPage(new { id });
    }

    public async Task<IActionResult> OnPostResetLinkAsync(string id)
    {
        if (!await Load(id)) return NotFound();
        ResetLink = await admin.CreateResetLinkAsync(id, ActorId);
        return Page();
    }

    public async Task<IActionResult> OnPostRevokeSessionsAsync(string id)
    {
        if (!await db.Users.AnyAsync(u => u.Id == id)) return NotFound();
        await admin.RevokeSessionsAsync(id, ActorId, HttpContext.ClientIp());
        return RedirectToPage(new { id });
    }

    private async Task<bool> Load(string id)
    {
        Subject = await db.Users.FindAsync(id);
        if (Subject is null) return false;
        Grants = await db.Grants.Where(g => g.UserId == id).OrderBy(g => g.AppId).ToListAsync();
        Roles = await db.AppRoles.OrderBy(r => r.AppId).ThenBy(r => r.Name).ToListAsync();
        LiveSessions = (await sessions.LiveForUserAsync(id)).Count;
        return true;
    }
}
