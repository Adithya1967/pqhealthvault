using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;
using PqHealthVault.Web.Services;

namespace PqHealthVault.Web.Pages;

public class IndexModel : PageModel
{
    private readonly ApplicationDbContext _db;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IKeyManagementService _keyMgmt;

    public IndexModel(ApplicationDbContext db, UserManager<ApplicationUser> userManager, IKeyManagementService keyMgmt)
    {
        _db = db;
        _userManager = userManager;
        _keyMgmt = keyMgmt;
    }

    public string UserFullName { get; set; } = string.Empty;
    public string DisplayRole { get; set; } = string.Empty;
    public bool CanUpload { get; set; }

    public int OwnedDocumentCount { get; set; }
    public int TotalVersionCount { get; set; }
    public int ActiveShareCount { get; set; }
    public int SharedWithMeCount { get; set; }
    public int ActiveKeyPairCount { get; set; }
    public int SecurityEventCount { get; set; }
    public int DeniedOrFailedEventCount { get; set; }

    public List<RecentDocItem> RecentDocuments { get; set; } = [];
    public List<AuditLog> RecentEvents { get; set; } = [];

    public sealed record RecentDocItem(Guid DocumentId, string Title, string Category, int VersionNumber, string OriginalFileName, long OriginalSizeBytes, DateTime UpdatedAtUtc);

    public async Task OnGetAsync()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return;

        await _keyMgmt.EnsureUserKeysAsync(user.Id);
        var roles = await _userManager.GetRolesAsync(user);
        string? primaryRole = roles.FirstOrDefault();
        bool isAdmin = roles.Contains(UserRoles.Administrator);

        UserFullName = user.FullName;
        DisplayRole = UserRoles.GetDisplayName(primaryRole);
        CanUpload = roles.Contains(UserRoles.Doctor) || roles.Contains(UserRoles.LabStaff);

        DateTime now = DateTime.UtcNow;

        OwnedDocumentCount = await _db.Documents.CountAsync(d => d.OwnerId == user.Id);
        TotalVersionCount = await _db.DocumentVersions.CountAsync(v => v.Document.OwnerId == user.Id);
        ActiveShareCount = await _db.SharePermissions.CountAsync(s =>
            s.GrantedByUserId == user.Id && s.Status == ShareStatus.Active && (s.ExpiresAtUtc == null || s.ExpiresAtUtc > now));
        SharedWithMeCount = await _db.SharePermissions.CountAsync(s =>
            s.RecipientUserId == user.Id && s.Status == ShareStatus.Active && (s.ExpiresAtUtc == null || s.ExpiresAtUtc > now));
        ActiveKeyPairCount = await _db.UserCryptoKeys.CountAsync(k => k.UserId == user.Id && k.IsActive);

        if (isAdmin)
        {
            SecurityEventCount = await _db.AuditLogs.CountAsync();
            DeniedOrFailedEventCount = await _db.AuditLogs.CountAsync(a => a.Outcome != AuditOutcome.Success);
            RecentEvents = await _db.AuditLogs.AsNoTracking()
                .OrderByDescending(a => a.CreatedAtUtc)
                .Take(6)
                .ToListAsync();
        }
        else
        {
            var myDocIds = await _db.Documents.Where(d => d.OwnerId == user.Id).Select(d => d.Id).ToListAsync();
            SecurityEventCount = await _db.AuditLogs.CountAsync(a => a.UserId == user.Id || (a.DocumentId != null && myDocIds.Contains(a.DocumentId.Value)));
            DeniedOrFailedEventCount = await _db.AuditLogs.CountAsync(a => a.Outcome != AuditOutcome.Success && (a.UserId == user.Id || (a.DocumentId != null && myDocIds.Contains(a.DocumentId.Value))));
            RecentEvents = await _db.AuditLogs.AsNoTracking()
                .Where(a => a.UserId == user.Id || (a.DocumentId != null && myDocIds.Contains(a.DocumentId.Value)))
                .OrderByDescending(a => a.CreatedAtUtc)
                .Take(6)
                .ToListAsync();
        }

        if (CanUpload)
        {
            RecentDocuments = await _db.Documents.AsNoTracking()
                .Where(d => d.OwnerId == user.Id)
                .OrderByDescending(d => d.UpdatedAtUtc)
                .Take(6)
                .Select(d => new RecentDocItem(
                    d.Id, d.Title, d.Category, d.CurrentVersionNumber,
                    d.Versions.OrderByDescending(v => v.VersionNumber).Select(v => v.OriginalFileName).FirstOrDefault() ?? "",
                    d.Versions.OrderByDescending(v => v.VersionNumber).Select(v => v.OriginalSizeBytes).FirstOrDefault(),
                    d.UpdatedAtUtc))
                .ToListAsync();
        }
        else
        {
            RecentDocuments = await _db.SharePermissions.AsNoTracking()
                .Where(s => s.RecipientUserId == user.Id && s.Status == ShareStatus.Active && (s.ExpiresAtUtc == null || s.ExpiresAtUtc > now))
                .OrderByDescending(s => s.GrantedAtUtc)
                .Take(6)
                .Select(s => new RecentDocItem(
                    s.DocumentId, s.Document.Title, s.Document.Category, s.DocumentVersion.VersionNumber,
                    s.DocumentVersion.OriginalFileName, s.DocumentVersion.OriginalSizeBytes, s.GrantedAtUtc))
                .ToListAsync();
        }
    }
}
