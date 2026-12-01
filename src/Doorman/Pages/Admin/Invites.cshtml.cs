using System.Security.Claims;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace Doorman.Pages.Admin;

[Authorize(Policy = AuthSetup.AdminPolicy)]
public class InvitesModel(DoormanDbContext db, InviteService invites, TimeProvider time) : PageModel
{
    public List<Invite> Invites { get; private set; } = [];
    public DateTime Now { get; private set; }

    public async Task OnGetAsync() => await Load();

    public async Task<IActionResult> OnPostRevokeAsync(string id)
    {
        await invites.RevokeAsync(id, User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        return RedirectToPage();
    }

    private async Task Load()
    {
        Now = time.GetUtcNow().UtcDateTime;
        // shortcut: newest 100 Invites, no paging.
        Invites = await db.Invites.Include(i => i.Grants).OrderByDescending(i => i.Created).Take(100).ToListAsync();
    }
}
