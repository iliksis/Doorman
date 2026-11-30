using System.Text.Json;
using Doorman.Data;

namespace Doorman.Audit;

public class AuditWriter(DoormanDbContext db, TimeProvider time)
{
    public async Task WriteAsync(string eventType, string? userId = null, string? appId = null,
        string? ip = null, object? details = null, CancellationToken ct = default)
    {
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
