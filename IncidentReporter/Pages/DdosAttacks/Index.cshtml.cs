using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using IncidentReporter.Data;
using IncidentReporter.Models;

namespace IncidentReporter.Pages.DdosAttacks;

public class IndexModel : PageModel
{
    private readonly ReporterContext _context;

    public IndexModel(ReporterContext context)
    {
        _context = context;
    }

    public IList<ApiDdosAttack> ApiDdosAttack { get; set; } = default!;

    public async Task OnGetAsync()
    {
        ApiDdosAttack = await _context.ApiDdosAttack.ToListAsync();
    }

    public async Task<IActionResult> OnPostDeleteAllAsync()
    {
        var all = await _context.ApiDdosAttack.ToListAsync();
        _context.ApiDdosAttack.RemoveRange(all);
        await _context.SaveChangesAsync();
        return RedirectToPage();
    }
}
