using Doorman.Data;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;

namespace Doorman.Identity;

/// <summary>Hourly: removes expired/invalid OpenIddict tokens and Authorizations (spec §7).</summary>
public class PruneService(IServiceScopeFactory scopes, TimeProvider time, ILogger<PruneService> log) : BackgroundService
{
    public static readonly TimeSpan AuditRetention = TimeSpan.FromDays(90);

    public async Task RunOnceAsync(CancellationToken ct = default)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<DoormanDbContext>();
        var now = time.GetUtcNow().UtcDateTime;
        var auditCutoff = now - AuditRetention;
        var idleCutoff = now - SessionService.MaxInactivity;
        var ageCutoff = now - SessionService.MaxAge;
        await db.AuditEvents.Where(e => e.Timestamp < auditCutoff).ExecuteDeleteAsync(ct);
        await db.UserSessions.Where(s => s.RevokedAt != null || s.LastSeen < idleCutoff || s.Created < ageCutoff).ExecuteDeleteAsync(ct);

        // After the local deletes: a failing OpenIddict prune must not block audit/Session retention.
        var threshold = time.GetUtcNow() - OidcSetup.RefreshLifetime;
        await scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>().PruneAsync(threshold, ct);
        await scope.ServiceProvider.GetRequiredService<IOpenIddictAuthorizationManager>().PruneAsync(threshold, ct);
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromHours(1), time);
        do
        {
            try
            {
                await RunOnceAsync(ct);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                log.LogError(e, "OpenIddict prune failed");
            }
        } while (await timer.WaitForNextTickAsync(ct));
    }
}
