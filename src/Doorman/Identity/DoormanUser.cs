using Microsoft.AspNetCore.Identity;

namespace Doorman.Identity;

public class DoormanUser : IdentityUser
{
    public string DisplayName { get; set; } = "";
    public bool IsAdmin { get; set; }
    public bool IsDeactivated { get; set; }
}
