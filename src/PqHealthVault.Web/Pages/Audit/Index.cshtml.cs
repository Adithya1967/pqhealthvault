using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;

namespace PqHealthVault.Web.Pages.Audit;

public class IndexModel : PageModel
{
    private const int PageSize = 50;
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

    public int TotalCount { get; set; }
    public int SuccessCount { get; set; }
    public int DeniedCount { get; set; }
    public int FailedCount { get; set; }
    public int FilteredCount { get; set; }
    public int TotalPages { get; set; } = 1;

    [BindProperty(SupportsGet = true)]
    public string? EventType { get; set; }

    [BindProperty(SupportsGet = true)]
    public string? Outcome { get; set; }

    [BindProperty(SupportsGet = true, Name = "q")]
    public string? Query { get; set; }

    [BindProperty(SupportsGet = true)]
    public DateTime? FromDate { get; set; }

    [BindProperty(SupportsGet = true)]
    public DateTime? ToDate { get; set; }

    [BindProperty(SupportsGet = true)]
    public int PageNumber { get; set; } = 1;

    public async Task OnGetAsync()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return;
        IsAdmin = await _userManager.IsInRoleAsync(user, UserRoles.Administrator);

        var baseQuery = _db.AuditLogs.AsNoTracking().AsQueryable();

        if (!IsAdmin)
        {
            var myDocIds = await _db.Documents.Where(d => d.OwnerId == user.Id).Select(d => d.Id).ToListAsync();
            baseQuery = baseQuery.Where(a => a.UserId == user.Id || (a.DocumentId != null && myDocIds.Contains(a.DocumentId.Value)));
        }

        TotalCount = await baseQuery.CountAsync();
        SuccessCount = await baseQuery.CountAsync(a => a.Outcome == AuditOutcome.Success);
        DeniedCount = await baseQuery.CountAsync(a => a.Outcome == AuditOutcome.Denied);
        FailedCount = await baseQuery.CountAsync(a => a.Outcome == AuditOutcome.Failed);

        EventTypes = await baseQuery.Select(a => a.EventType).Distinct().OrderBy(x => x).ToListAsync();

        var filtered = baseQuery;

        if (!string.IsNullOrWhiteSpace(EventType))
            filtered = filtered.Where(a => a.EventType == EventType);

        if (!string.IsNullOrWhiteSpace(Outcome) && Enum.TryParse<AuditOutcome>(Outcome, out var parsedOutcome))
            filtered = filtered.Where(a => a.Outcome == parsedOutcome);

        if (FromDate.HasValue)
        {
            var fromUtc = DateTime.SpecifyKind(FromDate.Value.Date, DateTimeKind.Utc);
            filtered = filtered.Where(a => a.CreatedAtUtc >= fromUtc);
        }

        if (ToDate.HasValue)
        {
            var toUtc = DateTime.SpecifyKind(ToDate.Value.Date.AddDays(1), DateTimeKind.Utc);
            filtered = filtered.Where(a => a.CreatedAtUtc < toUtc);
        }

        if (!string.IsNullOrWhiteSpace(Query))
        {
            string q = Query.Trim();
            filtered = filtered.Where(a =>
                a.Details.Contains(q) ||
                a.EventType.Contains(q) ||
                (a.UserEmail != null && a.UserEmail.Contains(q)));
        }

        FilteredCount = await filtered.CountAsync();
        TotalPages = Math.Max(1, (int)Math.Ceiling(FilteredCount / (double)PageSize));
        if (PageNumber < 1) PageNumber = 1;
        if (PageNumber > TotalPages) PageNumber = TotalPages;

        Logs = await filtered
            .OrderByDescending(a => a.CreatedAtUtc)
            .Skip((PageNumber - 1) * PageSize)
            .Take(PageSize)
            .ToListAsync();
    }
}
