using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;
using PqHealthVault.Web.Services;

namespace PqHealthVault.Web.Pages.Documents;

public class ShareModel : PageModel
{
    private readonly ApplicationDbContext _db;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly ISharingService _sharingService;
    private readonly IAuditService _audit;

    public ShareModel(ApplicationDbContext db, UserManager<ApplicationUser> userManager, ISharingService sharingService, IAuditService audit)
    {
        _db = db;
        _userManager = userManager;
        _sharingService = sharingService;
        _audit = audit;
    }

    [BindProperty(SupportsGet = true)]
    public Guid VersionId { get; set; }

    public Guid DocumentId { get; set; }
    public string DocumentTitle { get; set; } = string.Empty;
    public int VersionNumber { get; set; }
    public List<RecipientOption> AvailableRecipients { get; set; } = [];

    [BindProperty, Required]
    public string RecipientUserId { get; set; } = string.Empty;

    [BindProperty, StringLength(500)]
    public string? Notes { get; set; }

    [BindProperty, DataType(DataType.Date)]
    public DateTime? ExpiresAtLocal { get; set; }

    public sealed record RecipientOption(string UserId, string FullName, string Email, string RoleLabel);

    public async Task<IActionResult> OnGetAsync(Guid versionId)
    {
        VersionId = versionId;
        return await LoadContextAsync();
    }

    public async Task<IActionResult> OnPostAsync(Guid versionId)
    {
        VersionId = versionId;
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return Challenge();

        var loaded = await LoadContextAsync();
        if (loaded is not PageResult) return loaded;

        if (!ModelState.IsValid)
            return Page();

        DateTime? expiresUtc = ExpiresAtLocal.HasValue
            ? DateTime.SpecifyKind(ExpiresAtLocal.Value.Date.AddDays(1).AddSeconds(-1), DateTimeKind.Utc)
            : null;

        var roles = await _userManager.GetRolesAsync(user);
        var result = await _sharingService.ShareVersionAsync(
            versionId, user.Id, RecipientUserId, Notes, expiresUtc,
            HttpContext.Connection.RemoteIpAddress?.ToString(), roles.FirstOrDefault());

        if (!result.Success)
        {
            ModelState.AddModelError(string.Empty, result.ErrorMessage ?? "Could not share document.");
            return Page();
        }

        TempData["StatusMessage"] = "Document shared securely via recipient-specific ML-KEM-768 key encapsulation. Encrypted blob was not duplicated.";
        return RedirectToPage("/Documents/Details", new { id = DocumentId, versionId });
    }

    private async Task<IActionResult> LoadContextAsync()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return Challenge();

        var version = await _db.DocumentVersions
            .AsNoTracking()
            .Include(v => v.Document)
            .FirstOrDefaultAsync(v => v.Id == VersionId);

        if (version is null) return NotFound();
        if (!string.Equals(version.Document.OwnerId, user.Id, StringComparison.Ordinal))
        {
            var roles = await _userManager.GetRolesAsync(user);
            await _audit.LogAsync(
                AuditEventTypes.UnauthorizedAccessDenied,
                AuditOutcome.Denied,
                $"Denied share access for document {version.DocumentId} v{version.VersionNumber}: requester is not the document owner.",
                userId: user.Id,
                userEmail: user.Email,
                userRole: roles.FirstOrDefault(),
                documentId: version.DocumentId,
                documentVersionId: version.Id,
                ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString());
            return Forbid();
        }

        DocumentId = version.DocumentId;
        DocumentTitle = version.Document.Title;
        VersionNumber = version.VersionNumber;

        var users = await _db.Users.AsNoTracking()
            .Where(u => u.IsActive && u.Id != user.Id)
            .OrderBy(u => u.FullName)
            .ToListAsync();

        var options = new List<RecipientOption>();
        foreach (var u in users)
        {
            var r = await _userManager.GetRolesAsync(u);
            options.Add(new RecipientOption(u.Id, u.FullName, u.Email ?? "", UserRoles.GetDisplayName(r.FirstOrDefault())));
        }
        AvailableRecipients = options;
        return Page();
    }
}
