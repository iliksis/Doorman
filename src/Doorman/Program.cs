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
builder.Services.AddScoped<AuditWriter>();
builder.Services.AddScoped<GrantService>();
builder.Services.AddScoped<UserImport>();
builder.Services.AddDoormanAuth();
builder.AddDoormanOidc();
builder.Services.AddHostedService<Doorman.Identity.PruneService>();
builder.Services.AddDataProtection().PersistKeysToDbContext<DoormanDbContext>();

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

if (args.FirstOrDefault() == "import-users")
{
    using var cli = app.Services.CreateScope();
    return await UserImport.RunCliAsync(cli.ServiceProvider, args, Console.Out);
}

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
}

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
