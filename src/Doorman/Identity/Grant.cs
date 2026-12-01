namespace Doorman.Identity;

/// <summary>A Role an App defines. <see cref="AppId"/> is the OAuth client ID; names can't change.</summary>
public class AppRole
{
    public required string AppId { get; set; }
    public required string Name { get; set; }
}

/// <summary>A user's access to one App with exactly one Role (ADR 0002). Unique per user and App.</summary>
public class Grant
{
    public required string UserId { get; set; }
    public required string AppId { get; set; }
    public required string Role { get; set; }
}
