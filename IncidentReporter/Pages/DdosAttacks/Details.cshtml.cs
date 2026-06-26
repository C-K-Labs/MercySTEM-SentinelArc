using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using IncidentReporter.Data;
using IncidentReporter.Models;

namespace IncidentReporter.Pages.DdosAttacks;

public class DetailsModel : PageModel
{
    private readonly ReporterContext _context;

    public DetailsModel(ReporterContext context)
    {
        _context = context;
    }

    public ApiDdosAttack ApiDdosAttack { get; set; } = default!;

    public async Task<IActionResult> OnGetAsync(int? id)
    {
        if (id == null)
        {
            return NotFound();
        }

        var apiDdosAttack = await _context.ApiDdosAttack.FirstOrDefaultAsync(m => m.Id == id);
        if (apiDdosAttack == null)
        {
            return NotFound();
        }
        ApiDdosAttack = apiDdosAttack;
        return Page();
    }
}
