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

    public int PrimaryDocumentCount { get; set; }
    public int PrimaryVersionCount { get; set; }
    public int OutgoingActiveShareCount { get; set; }
    public int IncomingActiveShareCount { get; set; }
    public int ActiveKeyPairCount { get; set; }
    public int SecurityEventCount { get; set; }
    public int DeniedOrFailedEventCount { get; set; }

    public List<RecentDocItem> RecentDocuments { get; set; } = [];
    public List<AuditLog> RecentEvents { get; set; } = [];

    public sealed record RecentDocItem(Guid DocumentId, Guid VersionId, string Title, string Category, int VersionNumber, string OriginalFileName, long OriginalSizeBytes, DateTime UpdatedAtUtc, DateTime? ExpiresAtUtc = null);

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

        OutgoingActiveShareCount = await _db.SharePermissions.CountAsync(s =>
            s.GrantedByUserId == user.Id &&
            s.Status == ShareStatus.Active &&
            (s.ExpiresAtUtc == null || s.ExpiresAtUtc > now) &&
            s.RecipientKeyRecord.IsActive);

        var activeIncomingQuery = _db.SharePermissions.AsNoTracking()
            .Where(s =>
                s.RecipientUserId == user.Id &&
                s.Status == ShareStatus.Active &&
                (s.ExpiresAtUtc == null || s.ExpiresAtUtc > now) &&
                s.RecipientKeyRecord.IsActive);

        IncomingActiveShareCount = await activeIncomingQuery.CountAsync();

        if (CanUpload)
        {
            PrimaryDocumentCount = await _db.Documents.CountAsync(d => d.OwnerId == user.Id);
            PrimaryVersionCount = await _db.DocumentVersions.CountAsync(v => v.Document.OwnerId == user.Id);
        }
        else
        {
            var ownedDocIds = await _db.Documents.Where(d => d.OwnerId == user.Id).Select(d => d.Id).ToListAsync();
            var sharedDocIds = await activeIncomingQuery.Select(s => s.DocumentId).Distinct().ToListAsync();
            PrimaryDocumentCount = ownedDocIds.Union(sharedDocIds).Count();

            var ownedVerIds = await _db.DocumentVersions.Where(v => v.Document.OwnerId == user.Id).Select(v => v.Id).ToListAsync();
            var sharedVerIds = await activeIncomingQuery.Select(s => s.DocumentVersionId).Distinct().ToListAsync();
            PrimaryVersionCount = ownedVerIds.Union(sharedVerIds).Count();
        }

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
                    d.Id,
                    d.Versions.OrderByDescending(v => v.VersionNumber).Select(v => v.Id).FirstOrDefault(),
                    d.Title, d.Category, d.CurrentVersionNumber,
                    d.Versions.OrderByDescending(v => v.VersionNumber).Select(v => v.OriginalFileName).FirstOrDefault() ?? "",
                    d.Versions.OrderByDescending(v => v.VersionNumber).Select(v => v.OriginalSizeBytes).FirstOrDefault(),
                    d.UpdatedAtUtc))
                .ToListAsync();
        }
        else
        {
            RecentDocuments = await activeIncomingQuery
                .OrderByDescending(s => s.GrantedAtUtc)
                .Take(6)
                .Select(s => new RecentDocItem(
                    s.DocumentId, s.DocumentVersionId, s.Document.Title, s.Document.Category, s.DocumentVersion.VersionNumber,
                    s.DocumentVersion.OriginalFileName, s.DocumentVersion.OriginalSizeBytes, s.GrantedAtUtc, s.ExpiresAtUtc))
                .ToListAsync();
        }
    }
}
