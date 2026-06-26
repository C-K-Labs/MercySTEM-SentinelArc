using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using IncidentReporter.Data;
using IncidentReporter.Models;

namespace IncidentReporter.Pages.DdosAttacks;

public class CreateModel : PageModel
{
    private readonly ReporterContext _context;

    public CreateModel(ReporterContext context)
    {
        _context = context;
    }

    public IActionResult OnGet()
    {
        return Page();
    }

    [BindProperty]
    public ApiDdosAttack ApiDdosAttack { get; set; } = default!;

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ModelState.IsValid)
        {
            return Page();
        }

        _context.ApiDdosAttack.Add(ApiDdosAttack);
        await _context.SaveChangesAsync();

        return RedirectToPage("./Index");
    }
}
