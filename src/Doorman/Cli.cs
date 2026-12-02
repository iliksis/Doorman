using Doorman.Audit;
using Doorman.Identity;
using Microsoft.AspNetCore.Identity;

namespace Doorman;

public static class Cli
{
    /// <summary>Runs <c>create-admin &lt;username&gt;</c> or <c>reset-link &lt;username&gt;</c>; returns the process exit code.</summary>
    public static async Task<int> RunAsync(IServiceProvider services, string[] args, TextWriter output)
    {
        if (args is ["import-users", ..])
        {
            using var importScope = services.CreateScope();
            importScope.ServiceProvider.GetRequiredService<Actor>().Source = "cli";
            return await UserImport.RunCliAsync(importScope.ServiceProvider, args, output);
        }
        if (args is not [("create-admin" or "reset-link") and var command, var username])
        {
            await output.WriteLineAsync("Usage: Doorman.dll create-admin <username> | reset-link <username> | import-users <app> <export.json> [--dry-run]");
            return 2;
        }

        using var scope = services.CreateScope();
        scope.ServiceProvider.GetRequiredService<Actor>().Source = "cli";
        // Precondition of both commands: fail before create-admin leaves a half-created user.
        if (string.IsNullOrWhiteSpace(scope.ServiceProvider.GetRequiredService<IConfiguration>()["BaseUrl"]))
        {
            await output.WriteLineAsync("Set BaseUrl (e.g. https://doorman.example) so Reset links are absolute.");
            return 1;
        }
        var users = scope.ServiceProvider.GetRequiredService<UserManager<DoormanUser>>();
        var audit = scope.ServiceProvider.GetRequiredService<AuditWriter>();
        var links = scope.ServiceProvider.GetRequiredService<ResetLinkService>();

        DoormanUser? user;
        if (command == "create-admin")
        {
            user = new DoormanUser { UserName = username, DisplayName = username, IsAdmin = true };
            var created = await users.CreateAsync(user); // no password yet: the link sets it
            if (!created.Succeeded)
            {
                await output.WriteLineAsync(string.Join("; ", created.Errors.Select(e => e.Description)));
                return 1;
            }
        }
        else if ((user = await users.FindByNameAsync(username)) is null)
        {
            await output.WriteLineAsync($"No user '{username}'.");
            return 1;
        }

        var link = await links.CreateAsync(user);
        if (command == "create-admin") await audit.WriteAsync("cli.create_admin", user.Id);
        await output.WriteLineAsync(link);
        return 0;
    }
}
