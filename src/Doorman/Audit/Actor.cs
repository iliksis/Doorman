using System.Security.Claims;
using Doorman.Identity;

namespace Doorman.Audit;

/// <summary>Who is acting in this scope: the signed-in user and client IP of the current request, or a CLI run.</summary>
public class Actor(IHttpContextAccessor http)
{
    /// <summary>"web" in a request, "cli" once the CLI sets it, else "system".</summary>
    public string Source { get; set; } = http.HttpContext is null ? "system" : "web";
    public string? Id => http.HttpContext?.User.FindFirstValue(ClaimTypes.NameIdentifier);
    public string? Ip => http.HttpContext?.ClientIp();
}
