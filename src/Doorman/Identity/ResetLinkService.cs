using Doorman.Audit;
using Microsoft.AspNetCore.Identity;

namespace Doorman.Identity;

public class ResetLinkService(UserManager<DoormanUser> users, AuditWriter audit, IConfiguration config)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(24);

    /// <summary>Makes a 24-hour, single-use link (Identity's reset token, stored nowhere). Set "BaseUrl" so CLI links are absolute.</summary>
    public async Task<string> CreateAsync(DoormanUser user, string? ip = null)
    {
        var token = await users.GeneratePasswordResetTokenAsync(user);
        await audit.WriteAsync("reset.link_created", user.Id, ip: ip);
        var baseUrl = (config["BaseUrl"] ?? "http://localhost:5000").TrimEnd('/');
        return $"{baseUrl}/reset?userId={Uri.EscapeDataString(user.Id)}&token={Uri.EscapeDataString(token)}";
    }
}
