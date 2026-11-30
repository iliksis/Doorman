using System.Text.Json;
using Doorman.Data;
using Microsoft.EntityFrameworkCore;

namespace Doorman.Audit;

public class AuditWriter(IDbContextFactory<DoormanDbContext> dbFactory, TimeProvider time)
{
    public async Task WriteAsync(string eventType, string? userId = null, string? appId = null,
        string? ip = null, object? details = null, CancellationToken ct = default)
    {
        // Own context: never commits the caller's pending changes, and the event survives a rolled-back caller.
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        db.AuditEvents.Add(new AuditEvent
        {
            Timestamp = time.GetUtcNow().UtcDateTime,
            EventType = eventType,
            UserId = userId,
            AppId = appId,
            Ip = ip,
            Details = details is null ? null : JsonSerializer.Serialize(details),
        });
        await db.SaveChangesAsync(ct);
    }
}
