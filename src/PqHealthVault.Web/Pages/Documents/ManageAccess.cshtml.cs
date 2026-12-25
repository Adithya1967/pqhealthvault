using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;
using PqHealthVault.Web.Services;

namespace PqHealthVault.Web.Pages.Documents;

[Authorize(Policy = "CanUpload")]
public class ManageAccessModel : PageModel
{
    private readonly ApplicationDbContext _db;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly ISharingService _sharingService;

    public ManageAccessModel(ApplicationDbContext db, UserManager<ApplicationUser> userManager, ISharingService sharingService)
    {
        _db = db;
        _userManager = userManager;
        _sharingService = sharingService;
    }

    public List<SharePermission> Shares { get; set; } = [];
    public List<DocumentOption> OwnerDocuments { get; set; } = [];
    public List<VersionOption> OwnerVersions { get; set; } = [];
    public List<RecipientOption> AvailableRecipients { get; set; } = [];

    public int AllCount { get; set; }
    public int ActiveCount { get; set; }
    public int ExpiredCount { get; set; }
    public int RevokedCount { get; set; }

    [BindProperty(SupportsGet = true)]
    public string Tab { get; set; } = "all";

    [BindProperty(SupportsGet = true)]
    public Guid? DocumentId { get; set; }

    public sealed record DocumentOption(Guid Id, string Title);
    public sealed record VersionOption(Guid VersionId, Guid DocumentId, string Label);
    public sealed record RecipientOption(string UserId, string FullName, string Email, string RoleLabel);

    public async Task OnGetAsync()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return;
        DateTime now = DateTime.UtcNow;

        var allShares = await _db.SharePermissions
            .AsNoTracking()
            .Include(s => s.Document)
            .Include(s => s.DocumentVersion)
            .Include(s => s.RecipientUser)
            .Include(s => s.RecipientKeyRecord)
            .Where(s => s.Document.OwnerId == user.Id)
            .OrderBy(s => s.Status)
            .ThenByDescending(s => s.GrantedAtUtc)
            .ToListAsync();

        OwnerDocuments = allShares
            .Select(s => new DocumentOption(s.DocumentId, s.Document.Title))
            .DistinctBy(d => d.Id)
            .OrderBy(d => d.Title)
            .ToList();

        // Populate Grant Access dialog with ALL versions owned by the user (current & archived)
        var ownedDocs = await _db.Documents.AsNoTracking()
            .Include(d => d.Versions)
            .Where(d => d.OwnerId == user.Id)
            .OrderBy(d => d.Title)
            .ToListAsync();

        OwnerVersions = ownedDocs
            .SelectMany(d => d.Versions
                .OrderByDescending(v => v.VersionNumber)
                .Select(v => new VersionOption(
                    v.Id, d.Id,
                    $"{d.Title} — v{v.VersionNumber} ({(v.IsCurrent ? "Current" : "Archived")})")))
            .ToList();

        var recipients = await _db.Users.AsNoTracking()
            .Where(u => u.IsActive && u.Id != user.Id)
            .OrderBy(u => u.FullName)
            .ToListAsync();

        var recOpts = new List<RecipientOption>();
        foreach (var r in recipients)
        {
            var roles = await _userManager.GetRolesAsync(r);
            recOpts.Add(new RecipientOption(r.Id, r.FullName, r.Email ?? "", UserRoles.GetDisplayName(roles.FirstOrDefault())));
        }
        AvailableRecipients = recOpts;

        // Apply optional document filter before counts
        IEnumerable<SharePermission> scoped = allShares;
        if (DocumentId.HasValue)
            scoped = scoped.Where(s => s.DocumentId == DocumentId.Value);

        var scopedList = scoped.ToList();
        AllCount = scopedList.Count;
        ActiveCount = scopedList.Count(s => s.Status == ShareStatus.Active && (s.ExpiresAtUtc == null || s.ExpiresAtUtc > now) && s.RecipientKeyRecord.IsActive);
        ExpiredCount = scopedList.Count(s => s.Status == ShareStatus.Active && s.ExpiresAtUtc.HasValue && s.ExpiresAtUtc <= now);
        RevokedCount = scopedList.Count(s => s.Status == ShareStatus.Revoked || !s.RecipientKeyRecord.IsActive);

        Shares = Tab switch
        {
            "active" => scopedList.Where(s => s.Status == ShareStatus.Active && (s.ExpiresAtUtc == null || s.ExpiresAtUtc > now) && s.RecipientKeyRecord.IsActive).ToList(),
            "expired" => scopedList.Where(s => s.Status == ShareStatus.Active && s.ExpiresAtUtc.HasValue && s.ExpiresAtUtc <= now).ToList(),
            "revoked" => scopedList.Where(s => s.Status == ShareStatus.Revoked || !s.RecipientKeyRecord.IsActive).ToList(),
            _ => scopedList
        };
    }

    public async Task<IActionResult> OnPostGrantAsync(Guid versionId, string recipientUserId, DateTime? expiresAtLocal, string? notes)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return Challenge();
        var roles = await _userManager.GetRolesAsync(user);

        DateTime? expiresUtc = expiresAtLocal.HasValue
            ? DateTime.SpecifyKind(expiresAtLocal.Value.Date.AddDays(1).AddSeconds(-1), DateTimeKind.Utc)
            : null;

        var result = await _sharingService.ShareVersionAsync(
            versionId, user.Id, recipientUserId, notes, expiresUtc,
            HttpContext.Connection.RemoteIpAddress?.ToString(), roles.FirstOrDefault());

        if (result.Success)
            TempData["StatusMessage"] = "Access granted securely via recipient-specific ML-KEM-768 key record.";
        else
            TempData["ErrorMessage"] = result.ErrorMessage ?? "Could not grant access.";

        return RedirectToPage(new { tab = Tab, documentId = DocumentId });
    }

    public async Task<IActionResult> OnPostRevokeAsync(Guid shareId)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return Challenge();
        var roles = await _userManager.GetRolesAsync(user);

        var result = await _sharingService.RevokeShareAsync(
            shareId, user.Id, roles.FirstOrDefault(),
            HttpContext.Connection.RemoteIpAddress?.ToString());

        if (result.Success)
            TempData["StatusMessage"] = "Access revoked. Future server-mediated downloads are blocked.";
        else
            TempData["ErrorMessage"] = result.ErrorMessage ?? "Could not revoke permission.";

        return RedirectToPage(new { tab = Tab, documentId = DocumentId });
    }
}
