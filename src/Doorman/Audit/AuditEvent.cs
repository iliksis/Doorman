namespace Doorman.Audit;

public class AuditEvent
{
    public long Id { get; set; }
    /// <summary>UTC. SQLite can't sort or filter DateTimeOffset on the server.</summary>
    public DateTime Timestamp { get; set; }
    public required string EventType { get; set; }
    public string? UserId { get; set; }
    public string? AppId { get; set; }
    public string? Ip { get; set; }
    /// <summary>JSON as text.</summary>
    public string? Details { get; set; }
}
