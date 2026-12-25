using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;

namespace PqHealthVault.Web.Pages.Documents;

[Authorize(Policy = "CanUpload")]
public class IndexModel : PageModel
{
    private readonly ApplicationDbContext _db;
    private readonly UserManager<ApplicationUser> _userManager;

    public IndexModel(ApplicationDbContext db, UserManager<ApplicationUser> userManager)
    {
        _db = db;
        _userManager = userManager;
    }

    public List<DocumentRow> Documents { get; set; } = [];
    public List<string> Categories { get; set; } = [];
    public int AllCount { get; set; }
    public int SharedCount { get; set; }

    [BindProperty(SupportsGet = true)]
    public string Tab { get; set; } = "all";

    [BindProperty(SupportsGet = true, Name = "q")]
    public string? Query { get; set; }

    [BindProperty(SupportsGet = true)]
    public string? Category { get; set; }

    [BindProperty(SupportsGet = true)]
    public string Sort { get; set; } = "newest";

    public sealed record DocumentRow(
        Guid DocumentId,
        Guid CurrentVersionId,
        string Title,
        string Category,
        int CurrentVersionNumber,
        int VersionCount,
        string OriginalFileName,
        long OriginalSizeBytes,
        long CiphertextSizeBytes,
        int MetadataOverheadBytes,
        int ActiveShareCount,
        DateTime UpdatedAtUtc);

    public async Task OnGetAsync()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return;
        DateTime now = DateTime.UtcNow;

        var raw = await _db.Documents.AsNoTracking()
            .Where(d => d.OwnerId == user.Id)
            .Select(d => new
            {
                d.Id,
                d.Title,
                d.Category,
                d.CurrentVersionNumber,
                VersionCount = d.Versions.Count,
                Current = d.Versions.OrderByDescending(v => v.VersionNumber).FirstOrDefault(),
                ActiveShares = d.SharePermissions.Count(s =>
                    s.Status == ShareStatus.Active &&
                    (s.ExpiresAtUtc == null || s.ExpiresAtUtc > now) &&
                    s.RecipientKeyRecord.IsActive),
                d.UpdatedAtUtc
            })
            .ToListAsync();

        var rows = raw.Select(x => new DocumentRow(
            x.Id,
            x.Current?.Id ?? Guid.Empty,
            x.Title,
            x.Category,
            x.CurrentVersionNumber,
            x.VersionCount,
            x.Current?.OriginalFileName ?? "",
            x.Current?.OriginalSizeBytes ?? 0,
            x.Current?.CiphertextSizeBytes ?? 0,
            x.Current?.CryptoMetadata?.MetadataOverheadBytes ?? 0,
            x.ActiveShares,
            x.UpdatedAtUtc)).ToList();

        AllCount = rows.Count;
        SharedCount = rows.Count(r => r.ActiveShareCount > 0);
        Categories = rows.Select(r => r.Category).Distinct().OrderBy(c => c).ToList();

        IEnumerable<DocumentRow> filtered = rows;
        if (Tab == "shared")
            filtered = filtered.Where(r => r.ActiveShareCount > 0);

        if (!string.IsNullOrWhiteSpace(Category))
            filtered = filtered.Where(r => string.Equals(r.Category, Category, StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrWhiteSpace(Query))
        {
            string q = Query.Trim();
            filtered = filtered.Where(r =>
                r.Title.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                r.OriginalFileName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                r.Category.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        Documents = Sort switch
        {
            "oldest" => filtered.OrderBy(r => r.UpdatedAtUtc).ToList(),
            "title" => filtered.OrderBy(r => r.Title, StringComparer.OrdinalIgnoreCase).ToList(),
            "size" => filtered.OrderByDescending(r => r.OriginalSizeBytes).ToList(),
            _ => filtered.OrderByDescending(r => r.UpdatedAtUtc).ToList()
        };
    }
}
