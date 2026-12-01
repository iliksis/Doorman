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
    /// <summary>Chosen Role per App ID; an empty value means no Grant for that App.</summary>
    [BindProperty] public Dictionary<string, string> Roles { get; set; } = [];
    [BindProperty] public int Days { get; set; } = 7;
    public Dictionary<string, List<string>> AppRoles { get; private set; } = [];
    public List<Invite> Invites { get; private set; } = [];
    public DateTime Now { get; private set; }
    public string? Link { get; private set; }
    public string? Error { get; private set; }

    public Task OnGetAsync() => Load();

    public async Task OnPostCreateAsync()
    {
        try
        {
            var chosen = Roles.Where(r => !string.IsNullOrEmpty(r.Value)).ToDictionary(r => r.Key, r => r.Value);
            var code = await invites.CreateAsync(chosen, TimeSpan.FromDays(Math.Clamp(Days, 1, 90)), User.FindFirstValue(ClaimTypes.NameIdentifier)!);
            Link = $"{Request.Scheme}://{Request.Host}/register?code={code}";
        }
        catch (InvalidOperationException e) { Error = e.Message; }
        await Load();
    }

    public async Task<IActionResult> OnPostRevokeAsync(string id)
    {
        await invites.RevokeAsync(id, User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        return RedirectToPage();
    }

    private async Task Load()
    {
        Now = time.GetUtcNow().UtcDateTime;
        AppRoles = (await db.AppRoles.OrderBy(r => r.AppId).ThenBy(r => r.Name).ToListAsync())
            .GroupBy(r => r.AppId).ToDictionary(g => g.Key, g => g.Select(r => r.Name).ToList());
        // shortcut: newest 100 Invites, no paging.
        Invites = await db.Invites.Include(i => i.Grants).OrderByDescending(i => i.Created).Take(100).ToListAsync();
    }
}
