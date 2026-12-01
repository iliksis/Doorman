namespace Doorman.Identity;

/// <summary>An Admin-created, single-use registration code. Only the hash of the code is stored.</summary>
public class Invite
{
    public required string Id { get; set; }
    public required string CodeHash { get; set; }
    public DateTime Created { get; set; }
    public DateTime Expires { get; set; }
    public required string CreatedBy { get; set; }
    public DateTime? UsedAt { get; set; }
    public string? UsedBy { get; set; }
    public DateTime? RevokedAt { get; set; }
    public List<InviteGrant> Grants { get; set; } = [];
}

/// <summary>A Grant an Invite carries: one Role in one App.</summary>
public class InviteGrant
{
    public required string InviteId { get; set; }
    public required string AppId { get; set; }
    public required string Role { get; set; }
}
