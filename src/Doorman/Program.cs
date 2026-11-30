using Doorman.Audit;
using Doorman.Data;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorPages();
builder.Services.AddSingleton(TimeProvider.System);
var dbPath = Path.GetFullPath(builder.Configuration["Database:Path"] ?? "auth.db", builder.Environment.ContentRootPath);
// Fail loudly instead of creating the directory: a missing /data volume would silently put the DB on ephemeral disk.
if (!Directory.Exists(Path.GetDirectoryName(dbPath)))
    throw new InvalidOperationException($"Database directory for '{dbPath}' does not exist. Is the volume mounted?");
builder.Services.AddDbContextFactory<DoormanDbContext>(o => o.UseSqlite($"Data Source={dbPath}"));
builder.Services.AddScoped<AuditWriter>();
builder.Services.AddDataProtection().PersistKeysToDbContext<DoormanDbContext>();

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<DoormanDbContext>();
    db.Database.Migrate();
    // EF only creates new databases in WAL mode; this also covers existing ones.
    db.Database.ExecuteSqlRaw("PRAGMA journal_mode=WAL;");
}

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
}

app.UseRouting();
app.UseAuthorization();
app.MapStaticAssets();
app.MapRazorPages().WithStaticAssets();

app.Run();

public partial class Program;
