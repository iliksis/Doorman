using System.Security.Claims;
using Doorman.Identity;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using OpenIddict.Abstractions;

namespace Doorman.Pages.Admin.Apps;

[Authorize(Policy = AuthSetup.AdminPolicy)]
public class IndexModel(IOpenIddictApplicationManager apps, GrantService grants) : PageModel
{
    public List<string> AppIds { get; private set; } = [];
    public string? Error { get; private set; }
    /// <summary>The new client secret; only ever in the response to the create POST.</summary>
    public string? NewSecret { get; private set; }
    public string? CreatedApp { get; private set; }
    // Keeps what was typed when creating fails, so the form isn't emptied.
    public string FormClientId { get; private set; } = "";
    public string FormDisplayName { get; private set; } = "";
    public string FormRedirectUris { get; private set; } = "";
    public bool FormConfidential { get; private set; } = true;

    public Task OnGetAsync() => LoadAsync();

    public async Task<IActionResult> OnPostAsync(string? clientId, string? displayName, string? redirectUris, bool confidential)
    {
        Response.Headers.CacheControl = "no-store"; // the response may carry the client secret
        (FormClientId, FormDisplayName, FormRedirectUris, FormConfidential) = (clientId ?? "", displayName ?? "", redirectUris ?? "", confidential);
        try
        {
            var uris = (redirectUris ?? "").Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            NewSecret = await grants.CreateAppAsync(clientId?.Trim() ?? "", displayName ?? "", uris, confidential, User.FindFirstValue(ClaimTypes.NameIdentifier)!, HttpContext.ClientIp());
            CreatedApp = clientId!.Trim();
            (FormClientId, FormDisplayName, FormRedirectUris, FormConfidential) = ("", "", "", true);
        }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException) { Error = e.Message; }
        await LoadAsync();
        return Page();
    }

    private async Task LoadAsync()
    {
        await foreach (var a in apps.ListAsync()) AppIds.Add((await apps.GetClientIdAsync(a))!);
        AppIds.Sort(StringComparer.OrdinalIgnoreCase);
    }
}
