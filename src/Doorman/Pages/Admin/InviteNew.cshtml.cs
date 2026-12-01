using System.Security.Claims;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace Doorman.Pages.Admin;

[Authorize(Policy = AuthSetup.AdminPolicy)]
public class InviteNewModel(DoormanDbContext db, InviteService invites, TimeProvider time) : PageModel
{
    /// <summary>Chosen Role per App ID; an empty value means no Grant for that App.</summary>
    [BindProperty] public Dictionary<string, string> Roles { get; set; } = [];
    [BindProperty] public int Days { get; set; } = 7;
    public Dictionary<string, List<string>> AppRoles { get; private set; } = [];
    /// <summary>The invite link; only set in the response to the create POST, because the code is never stored.</summary>
    public string? Link { get; private set; }
    public Dictionary<string, string> Granted { get; private set; } = [];
    public DateTime Expires { get; private set; }
    public string? Error { get; private set; }

    public Task OnGetAsync() => Load();

    public async Task OnPostAsync()
    {
        Response.Headers.CacheControl = "no-store"; // the response carries the invite link
        try
        {
            Granted = Roles.Where(r => !string.IsNullOrEmpty(r.Value)).ToDictionary(r => r.Key, r => r.Value);
            var days = Math.Clamp(Days, 1, 90);
            var code = await invites.CreateAsync(Granted, TimeSpan.FromDays(days), User.FindFirstValue(ClaimTypes.NameIdentifier)!);
            Link = $"{Request.Scheme}://{Request.Host}/register?code={code}";
            Expires = time.GetUtcNow().UtcDateTime.AddDays(days);
        }
        catch (InvalidOperationException e) { Error = e.Message; }
        await Load();
    }

    private async Task Load() =>
        AppRoles = (await db.AppRoles.OrderBy(r => r.AppId).ThenBy(r => r.Name).ToListAsync())
            .GroupBy(r => r.AppId).ToDictionary(g => g.Key, g => g.Select(r => r.Name).ToList());
}
