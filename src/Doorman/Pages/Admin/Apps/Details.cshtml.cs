using System.Security.Claims;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace Doorman.Pages.Admin.Apps;

[Authorize(Policy = AuthSetup.AdminPolicy)]
public class DetailsModel(DoormanDbContext db, IOpenIddictApplicationManager apps, GrantService grants) : PageModel
{
    [BindProperty(SupportsGet = true)] public string Id { get; set; } = "";
    [BindProperty(SupportsGet = true)] public bool ConfirmDelete { get; set; }
    public List<string> Roles { get; private set; } = [];
    public List<string> RedirectUris { get; private set; } = [];
    public bool Confidential { get; private set; }
    public int AffectedUsers { get; private set; }
    public string? Error { get; private set; }
    /// <summary>The renewed client secret; only ever in the response to the renew POST.</summary>
    public string? NewSecret { get; private set; }

    private string Actor => User.FindFirstValue(ClaimTypes.NameIdentifier)!;

    public async Task<IActionResult> OnGetAsync() => await LoadAsync() ? Page() : NotFound();

    public Task<IActionResult> OnPostAddRoleAsync(string? name) => Act(() => grants.CreateRoleAsync(Id, name?.Trim() ?? "", Actor));

    public Task<IActionResult> OnPostDeleteRoleAsync(string name) => Act(() => grants.DeleteRoleAsync(Id, name, Actor));

    public Task<IActionResult> OnPostRenewAsync() => Act(async () => NewSecret = await grants.RenewSecretAsync(Id, Actor));

    public async Task<IActionResult> OnPostDeleteAsync()
    {
        try { await grants.DeleteAppAsync(Id, Actor); }
        catch (InvalidOperationException e) { Error = e.Message; return await LoadAsync() ? Page() : NotFound(); }
        return RedirectToPage("Index");
    }

    private async Task<IActionResult> Act(Func<Task> action)
    {
        try { await action(); }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException) { Error = e.Message; }
        return await LoadAsync() ? Page() : NotFound();
    }

    private async Task<bool> LoadAsync()
    {
        var app = await apps.FindByClientIdAsync(Id);
        if (app is null) return false;
        Confidential = await apps.HasClientTypeAsync(app, OpenIddict.Abstractions.OpenIddictConstants.ClientTypes.Confidential);
        RedirectUris = [.. await apps.GetRedirectUrisAsync(app)];
        Roles = await db.AppRoles.Where(r => r.AppId == Id).Select(r => r.Name).OrderBy(n => n).ToListAsync();
        AffectedUsers = await db.Grants.CountAsync(g => g.AppId == Id);
        return true;
    }
}
