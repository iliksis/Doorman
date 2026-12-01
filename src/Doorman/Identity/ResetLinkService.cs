using Doorman.Audit;
using Microsoft.AspNetCore.Identity;

namespace Doorman.Identity;

public class ResetLinkService(UserManager<DoormanUser> users, AuditWriter audit, IConfiguration config)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(24);

    /// <summary>Makes a 24-hour, single-use link (Identity's reset token, stored nowhere). Needs the "BaseUrl" setting.</summary>
    public async Task<string> CreateAsync(DoormanUser user, string? ip = null, string? actorId = null)
    {
        var baseUrl = (config["BaseUrl"] ?? throw new InvalidOperationException("Set BaseUrl (e.g. https://doorman.example) so Reset links are absolute.")).TrimEnd('/');
        var token = await users.GeneratePasswordResetTokenAsync(user);
        await audit.WriteAsync("reset.link_created", user.Id, ip: ip, details: actorId is null ? null : new { actorId });
        return $"{baseUrl}/reset?userId={Uri.EscapeDataString(user.Id)}&token={Uri.EscapeDataString(token)}";
    }
}
