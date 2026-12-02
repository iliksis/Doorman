using System.Text.Json;
using System.Text.Json.Nodes;
using Doorman.Data;
using Microsoft.EntityFrameworkCore;

namespace Doorman.Audit;

/// <summary>
/// Writes audit events. The IP and the acting user come from the scope's <see cref="Actor"/>: Details get
/// <c>actorId</c> when someone other than the event's user acted, and <c>source</c> when not from a web request.
/// </summary>
public class AuditWriter(IDbContextFactory<DoormanDbContext> dbFactory, TimeProvider time, Actor actor)
{
    public async Task WriteAsync(string eventType, string? userId = null, string? appId = null,
        object? details = null, CancellationToken ct = default)
    {
        var json = details is null ? [] : JsonSerializer.SerializeToNode(details)!.AsObject();
        if (actor.Id is { } actorId && actorId != userId) json["actorId"] = actorId;
        if (actor.Source != "web") json["source"] = actor.Source;
        // Own context: never commits the caller's pending changes, and the event survives a rolled-back caller.
        await using var db = await dbFactory.CreateDbContextAsync(ct);
        db.AuditEvents.Add(new AuditEvent
        {
            Timestamp = time.GetUtcNow().UtcDateTime,
            EventType = eventType,
            UserId = userId,
            AppId = appId,
            Ip = actor.Ip,
            Details = json.Count == 0 ? null : json.ToJsonString(),
        });
        await db.SaveChangesAsync(ct);
    }
}
