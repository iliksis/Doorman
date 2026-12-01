using Doorman.Audit;
using Doorman.Identity;
using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace Doorman.Data;

public class DoormanDbContext(DbContextOptions<DoormanDbContext> options)
    : IdentityUserContext<DoormanUser>(options), IDataProtectionKeyContext
{
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();
    public DbSet<UserSession> UserSessions => Set<UserSession>();
    public DbSet<AppRole> AppRoles => Set<AppRole>();
    public DbSet<Grant> Grants => Set<Grant>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        base.OnModelCreating(b);
        b.Entity<UserSession>(e =>
        {
            e.HasIndex(x => x.UserId);
            e.HasOne<DoormanUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
        });
        b.Entity<AppRole>().HasKey(x => new { x.AppId, x.Name });
        b.Entity<Grant>(e =>
        {
            e.HasKey(x => new { x.UserId, x.AppId });
            e.HasOne<DoormanUser>().WithMany().HasForeignKey(x => x.UserId).OnDelete(DeleteBehavior.Cascade);
            // Restrict: a Role can be deleted only while no Grant uses it.
            e.HasOne<AppRole>().WithMany().HasForeignKey(x => new { x.AppId, x.Role }).OnDelete(DeleteBehavior.Restrict);
        });
    }
}
