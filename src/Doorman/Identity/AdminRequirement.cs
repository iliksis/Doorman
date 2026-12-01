using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;

namespace Doorman.Identity;

public class AdminRequirement : IAuthorizationRequirement;

/// <summary>Reads IsAdmin from the DB on each check, so a demotion bites immediately instead of when the cookie ends.</summary>
public class AdminHandler(UserManager<DoormanUser> users) : AuthorizationHandler<AdminRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext ctx, AdminRequirement req)
    {
        var user = await users.GetUserAsync(ctx.User);
        if (user is { IsAdmin: true, IsDeactivated: false }) ctx.Succeed(req);
    }
}
