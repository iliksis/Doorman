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
    [BindProperty(SupportsGet = true)] public string? User { get; set; }
    [BindProperty(SupportsGet = true)] public string? App { get; set; }
    [BindProperty(SupportsGet = true)] public string? EventType { get; set; }

    public record Row(AuditEvent Event, string? UserName);
    public List<Row> Rows { get; private set; } = [];

    public async Task OnGetAsync()
    {
        var q = db.AuditEvents.AsQueryable();
        if (!string.IsNullOrWhiteSpace(User))
            q = q.Where(e => e.UserId == User || db.Users.Any(u => u.Id == e.UserId && u.UserName == User));
        if (!string.IsNullOrWhiteSpace(App)) q = q.Where(e => e.AppId == App);
        if (!string.IsNullOrWhiteSpace(EventType)) q = q.Where(e => e.EventType == EventType);
        // shortcut: newest 500 only, no paging; add paging when the log outgrows that.
        Rows = await q.OrderByDescending(e => e.Timestamp).ThenByDescending(e => e.Id).Take(500)
            .Select(e => new Row(e, db.Users.Where(u => u.Id == e.UserId).Select(u => u.UserName).FirstOrDefault()))
            .ToListAsync();
    }
}
