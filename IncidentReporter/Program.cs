using Microsoft.EntityFrameworkCore;
using IncidentReporter.Data;
using IncidentReporter.Models;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorPages();
builder.Services.AddDbContext<ReporterContext>(options =>
    options.UseSqlite(builder.Configuration.GetConnectionString("ReporterContext")
        ?? throw new InvalidOperationException("Connection string 'ReporterContext' not found.")));

builder.WebHost.UseUrls("http://0.0.0.0:5001");

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<ReporterContext>();
    db.Database.EnsureCreated();
}

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseRouting();
app.UseAuthorization();
app.MapStaticAssets();
app.MapRazorPages().WithStaticAssets();

app.MapPost("/api/ddos", async (ApiDdosAttack attack, ReporterContext db) =>
{
    // Validate the attacker-supplied IP before persisting (defense in depth;
    // the dashboard also renders the IP as text rather than HTML).
    if (string.IsNullOrWhiteSpace(attack.IP) || !System.Net.IPAddress.TryParse(attack.IP, out _))
        return Results.BadRequest(new { error = "invalid IP" });
    db.ApiDdosAttack.Add(attack);
    await db.SaveChangesAsync();
    return Results.Created($"/api/ddos/{attack.Id}", attack);
});

app.Run();
