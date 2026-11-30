namespace Doorman.Identity;

public class UserSession
{
    public required string Id { get; set; }
    public required string UserId { get; set; }
    /// <summary>UTC.</summary>
    public DateTime Created { get; set; }
    /// <summary>UTC.</summary>
    public DateTime LastSeen { get; set; }
    public string? Ip { get; set; }
    public string? UserAgent { get; set; }
    public DateTime? RevokedAt { get; set; }
}
