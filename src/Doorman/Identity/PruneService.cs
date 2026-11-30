using OpenIddict.Abstractions;

namespace Doorman.Identity;

/// <summary>Hourly: removes expired/invalid OpenIddict tokens and Authorizations (spec §7).</summary>
public class PruneService(IServiceScopeFactory scopes, TimeProvider time, ILogger<PruneService> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(1), time);
        do
        {
            try
            {
                using var scope = scopes.CreateScope();
                var threshold = time.GetUtcNow() - OidcSetup.RefreshLifetime;
                await scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>().PruneAsync(threshold, ct);
                await scope.ServiceProvider.GetRequiredService<IOpenIddictAuthorizationManager>().PruneAsync(threshold, ct);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                log.LogError(e, "OpenIddict prune failed");
            }
        } while (await timer.WaitForNextTickAsync(ct));
    }
}
