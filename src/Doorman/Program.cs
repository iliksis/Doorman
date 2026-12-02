using Doorman;
using Doorman.Audit;
using Doorman.Data;
using Doorman.Identity;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorPages();
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddDbContextFactory<DoormanDbContext>((sp, o) =>
    o.UseSqlite($"Data Source={DatabasePath(sp.GetRequiredService<IConfiguration>(), sp.GetRequiredService<IHostEnvironment>())}").UseOpenIddict());
builder.Services.AddHttpContextAccessor();
builder.Services.AddScoped<Actor>();
builder.Services.AddScoped<AuditWriter>();
builder.Services.AddScoped<GrantService>();
builder.Services.AddScoped<InviteService>();
builder.Services.AddScoped<UserImport>();
builder.Services.AddDoormanAuth();
builder.Services.AddDoormanHardening();
builder.AddDoormanOidc();
builder.Services.AddHostedService<Doorman.Identity.PruneService>();
builder.AddDoormanKeyRing();

var app = builder.Build();

// Fail loudly instead of creating the directory: a missing /data volume would silently put the DB on ephemeral disk.
var dbPath = DatabasePath(app.Configuration, app.Environment);
if (!Directory.Exists(Path.GetDirectoryName(dbPath)))
    throw new InvalidOperationException($"Database directory for '{dbPath}' does not exist. Is the volume mounted?");

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<DoormanDbContext>();
    db.Database.Migrate();
    // EF only creates new databases in WAL mode; this also covers existing ones.
    db.Database.ExecuteSqlRaw("PRAGMA journal_mode=WAL;");
}

// Host flags (e.g. from the test factory) start with "-"; anything else is a CLI command.
if (args is [var first, ..] && !first.StartsWith('-')) return await Cli.RunAsync(app.Services, args, Console.Out);

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
}

app.UseDoormanHardening();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.MapDoormanOidc();
app.MapStaticAssets().AllowAnonymous();
app.MapRazorPages().WithStaticAssets();

app.Run();
return 0;

public partial class Program
{
    static string DatabasePath(IConfiguration config, IHostEnvironment env) =>
        Path.GetFullPath(config["Database:Path"] ?? "auth.db", env.ContentRootPath);
}
