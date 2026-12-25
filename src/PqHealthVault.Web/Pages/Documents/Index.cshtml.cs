using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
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

        Documents = await _db.Documents.AsNoTracking()
            .Where(d => d.OwnerId == user.Id)
            .OrderByDescending(d => d.UpdatedAtUtc)
            .Select(d => new
            {
                d.Id,
                d.Title,
                d.Category,
                d.CurrentVersionNumber,
                VersionCount = d.Versions.Count,
                Current = d.Versions.OrderByDescending(v => v.VersionNumber).FirstOrDefault(),
                ActiveShares = d.SharePermissions.Count(s => s.Status == ShareStatus.Active && (s.ExpiresAtUtc == null || s.ExpiresAtUtc > now)),
                d.UpdatedAtUtc
            })
            .ToListAsync()
            .ContinueWith(t => t.Result.Select(x => new DocumentRow(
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
                x.UpdatedAtUtc)).ToList());
    }
}
