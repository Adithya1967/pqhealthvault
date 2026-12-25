using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;

namespace PqHealthVault.Web.Pages.Audit;

public class IndexModel : PageModel
{
    private readonly ApplicationDbContext _db;
    private readonly UserManager<ApplicationUser> _userManager;

    public IndexModel(ApplicationDbContext db, UserManager<ApplicationUser> userManager)
    {
        _db = db;
        _userManager = userManager;
    }

    public bool IsAdmin { get; set; }
    public List<AuditLog> Logs { get; set; } = [];
    public List<string> EventTypes { get; set; } = [];

    [BindProperty(SupportsGet = true)]
    public string? EventType { get; set; }

    [BindProperty(SupportsGet = true)]
    public string? Outcome { get; set; }

    public async Task OnGetAsync()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return;
        IsAdmin = await _userManager.IsInRoleAsync(user, UserRoles.Administrator);

        var query = _db.AuditLogs.AsNoTracking().AsQueryable();

        if (!IsAdmin)
        {
            var myDocIds = await _db.Documents.Where(d => d.OwnerId == user.Id).Select(d => d.Id).ToListAsync();
            query = query.Where(a => a.UserId == user.Id || (a.DocumentId != null && myDocIds.Contains(a.DocumentId.Value)));
        }

        EventTypes = await query.Select(a => a.EventType).Distinct().OrderBy(x => x).ToListAsync();

        if (!string.IsNullOrWhiteSpace(EventType))
            query = query.Where(a => a.EventType == EventType);

        if (!string.IsNullOrWhiteSpace(Outcome) && Enum.TryParse<AuditOutcome>(Outcome, out var parsedOutcome))
            query = query.Where(a => a.Outcome == parsedOutcome);

        Logs = await query.OrderByDescending(a => a.CreatedAtUtc).Take(200).ToListAsync();
    }
}
