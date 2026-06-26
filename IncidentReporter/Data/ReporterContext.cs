using Microsoft.EntityFrameworkCore;
using IncidentReporter.Models;

namespace IncidentReporter.Data;

public class ReporterContext : DbContext
{
    public ReporterContext(DbContextOptions<ReporterContext> options)
        : base(options)
    {
    }

    public DbSet<ApiDdosAttack> ApiDdosAttack { get; set; } = default!;
    public DbSet<ApiAbuseReport> ApiAbuseReport { get; set; } = default!;
}
