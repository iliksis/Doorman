using System.Text.Json;
using Doorman.Audit;
using Doorman.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace Doorman.Identity;

public record ImportLine(string AppUserId, string Username, string Outcome, string? Detail = null);

public record ImportResult(IReadOnlyList<ImportLine> Lines, IReadOnlyDictionary<string, string> Mapping,
    IReadOnlyDictionary<string, string> ResetLinks)
{
    public bool HasConflicts => Lines.Any(l => l.Outcome == "conflict");
}

/// <summary>Imports an App's user export (spec §9). Re-running is safe: existing Grants with the same Role are left alone.</summary>
public class UserImport(UserManager<DoormanUser> users, DoormanDbContext db, GrantService grants, AuditWriter audit,
    IOpenIddictApplicationManager apps)
{
    private const string Actor = "cli:import-users";
    private record ExportUser(JsonElement Id, string? Username, string? DisplayName, string? Role);

    public async Task<ImportResult> RunAsync(string appId, string json, bool dryRun, string baseUrl)
    {
        if (await apps.FindByClientIdAsync(appId) is null) throw new InvalidOperationException($"App '{appId}' doesn't exist.");
        var export = JsonSerializer.Deserialize<List<ExportUser>>(json, JsonSerializerOptions.Web)
            ?? throw new InvalidOperationException("Export must be a JSON array.");
        var roles = (await db.AppRoles.Where(r => r.AppId == appId).Select(r => r.Name).ToListAsync()).ToHashSet();

        var lines = new List<ImportLine>();
        var mapping = new Dictionary<string, string>();
        var links = new Dictionary<string, string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var e in export)
        {
            var id = e.Id.ValueKind == JsonValueKind.String ? e.Id.GetString() ?? "" : e.Id.GetRawText();
            var name = e.Username?.Trim() ?? "";
            string? problem = id is "" or "null" || name == "" || string.IsNullOrWhiteSpace(e.Role) ? "id, username and role are required"
                : !roles.Contains(e.Role) ? $"role '{e.Role}' doesn't exist in App '{appId}'"
                : !seen.Add(name) ? "username appears twice in the export"
                : null;
            if (problem is not null) { lines.Add(new(id, name, "conflict", problem)); continue; }

            var user = await users.FindByNameAsync(name);
            var grant = user is null ? null : await db.Grants.FindAsync(user.Id, appId);
            if (grant is not null && grant.Role != e.Role)
            {
                lines.Add(new(id, name, "conflict", $"already has role '{grant.Role}', export says '{e.Role}'"));
                continue;
            }
            var outcome = user is null ? "create" : grant is null ? "merge" : "unchanged";
            lines.Add(new(id, name, outcome));
            if (dryRun) continue;

            if (user is null)
            {
                user = new DoormanUser { UserName = name, DisplayName = e.DisplayName ?? "" };
                var created = await users.CreateAsync(user);
                if (!created.Succeeded) throw new InvalidOperationException($"Creating '{name}' failed: {string.Join(", ", created.Errors.Select(x => x.Description))}");
            }
            if (grant is null) await grants.SetGrantAsync(user.Id, appId, e.Role!, Actor);
            mapping[id] = user.Id;
            // Only users who still can't sign in need a link; merged users keep their password.
            if (user.PasswordHash is null)
                links[name] = $"{baseUrl.TrimEnd('/')}/reset?userId={Uri.EscapeDataString(user.Id)}&token={Uri.EscapeDataString(await users.GeneratePasswordResetTokenAsync(user))}";
        }

        if (!dryRun)
            await audit.WriteAsync("import-users", appId: appId, details: new
            {
                created = lines.Count(l => l.Outcome == "create"), merged = lines.Count(l => l.Outcome == "merge"),
                unchanged = lines.Count(l => l.Outcome == "unchanged"), conflicts = lines.Count(l => l.Outcome == "conflict"),
            });
        return new(lines, mapping, links);
    }

    /// <summary>CLI entry: <c>import-users &lt;app&gt; &lt;export.json&gt; [--dry-run]</c>. Writes <c>&lt;app&gt;-mapping.json</c> next to the export. Returns the exit code.</summary>
    public static async Task<int> RunCliAsync(IServiceProvider sp, string[] args, TextWriter @out)
    {
        var dryRun = args.Contains("--dry-run");
        var pos = args.Skip(1).Where(a => a != "--dry-run").ToArray();
        if (pos.Length != 2) { await @out.WriteLineAsync("Usage: import-users <app> <export.json> [--dry-run]"); return 2; }
        var baseUrl = sp.GetRequiredService<IConfiguration>()["BaseUrl"] ?? "http://localhost:8080";
        var result = await sp.GetRequiredService<UserImport>().RunAsync(pos[0], await File.ReadAllTextAsync(pos[1]), dryRun, baseUrl);
        foreach (var l in result.Lines) await @out.WriteLineAsync($"{l.Outcome,-9} {l.Username} (app id {l.AppUserId}){(l.Detail is null ? "" : ": " + l.Detail)}");
        if (dryRun) return result.HasConflicts ? 1 : 0;
        foreach (var (name, link) in result.ResetLinks) await @out.WriteLineAsync($"Reset link for {name}: {link}");
        var path = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(pos[1]))!, $"{pos[0]}-mapping.json");
        await File.WriteAllTextAsync(path, JsonSerializer.Serialize(result.Mapping, new JsonSerializerOptions { WriteIndented = true }));
        await @out.WriteLineAsync($"Mapping written to {path}");
        return result.HasConflicts ? 1 : 0;
    }
}
