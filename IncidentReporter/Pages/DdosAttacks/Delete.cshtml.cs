using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using IncidentReporter.Data;
using IncidentReporter.Models;

namespace IncidentReporter.Pages.DdosAttacks;

public class DeleteModel : PageModel
{
    private readonly ReporterContext _context;

    public DeleteModel(ReporterContext context)
    {
        _context = context;
    }

    [BindProperty]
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

    public async Task<IActionResult> OnPostAsync(int? id)
    {
        if (id == null)
        {
            return NotFound();
        }

        var apiDdosAttack = await _context.ApiDdosAttack.FindAsync(id);
        if (apiDdosAttack != null)
        {
            ApiDdosAttack = apiDdosAttack;
            _context.ApiDdosAttack.Remove(ApiDdosAttack);
            await _context.SaveChangesAsync();
        }

        return RedirectToPage("./Index");
    }
}
