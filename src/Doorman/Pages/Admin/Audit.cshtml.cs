using Doorman.Audit;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;

namespace Doorman.Pages.Admin;

[Authorize(Policy = AuthSetup.AdminPolicy)]
public class AuditModel(DoormanDbContext db) : PageModel
{
    [BindProperty(Name = "user", SupportsGet = true)] public string? UserFilter { get; set; }
    [BindProperty(SupportsGet = true)] public string? App { get; set; }
    [BindProperty(SupportsGet = true)] public string? EventType { get; set; }

    public record Row(AuditEvent Event, string? UserName);
    public List<Row> Rows { get; private set; } = [];
    public bool Truncated { get; private set; }
    private const int PageSize = 500;

    public async Task OnGetAsync()
    {
        var q = db.AuditEvents.AsQueryable();
        if (!string.IsNullOrWhiteSpace(UserFilter))
        {
            var norm = UserFilter.ToUpperInvariant(); // Identity looks usernames up case-insensitively
            q = q.Where(e => e.UserId == UserFilter || db.Users.Any(u => u.Id == e.UserId && u.NormalizedUserName == norm));
        }
        if (!string.IsNullOrWhiteSpace(App)) q = q.Where(e => e.AppId == App);
        if (!string.IsNullOrWhiteSpace(EventType)) q = q.Where(e => e.EventType == EventType);
        // shortcut: newest 500 only, no paging; add paging when the log outgrows that.
        Rows = await q.OrderByDescending(e => e.Timestamp).ThenByDescending(e => e.Id).Take(PageSize + 1)
            .Select(e => new Row(e, db.Users.Where(u => u.Id == e.UserId).Select(u => u.UserName).FirstOrDefault()))
            .ToListAsync();
        Truncated = Rows.Count > PageSize;
        if (Truncated) Rows.RemoveAt(PageSize);
    }
}
