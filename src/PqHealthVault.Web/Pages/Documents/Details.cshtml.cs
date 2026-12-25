using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;
using PqHealthVault.Web.Services;

namespace PqHealthVault.Web.Pages.Documents;

public class DetailsModel : PageModel
{
    private readonly ApplicationDbContext _db;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IDocumentService _docService;

    public DetailsModel(ApplicationDbContext db, UserManager<ApplicationUser> userManager, IDocumentService docService)
    {
        _db = db;
        _userManager = userManager;
        _docService = docService;
    }

    public Document Doc { get; set; } = null!;
    public DocumentVersion SelectedVersion { get; set; } = null!;
    public List<DocumentVersion> Versions { get; set; } = [];
    public List<SharePermission> Shares { get; set; } = [];
    public bool IsOwner { get; set; }
    public SignatureCheckResult? SignatureCheck { get; set; }

    public async Task<IActionResult> OnGetAsync(Guid id, Guid? versionId = null)
    {
        return await LoadAsync(id, versionId);
    }

    public async Task<IActionResult> OnPostVerifySignatureAsync(Guid id, Guid versionId)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return Challenge();
        var roles = await _userManager.GetRolesAsync(user);

        var loaded = await LoadAsync(id, versionId);
        if (loaded is not PageResult) return loaded;

        SignatureCheck = await _docService.VerifyVersionSignatureAsync(
            versionId, user.Id, user.Email, roles.FirstOrDefault(),
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Page();
    }

    private async Task<IActionResult> LoadAsync(Guid id, Guid? versionId)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return Challenge();

        var doc = await _db.Documents
            .AsNoTracking()
            .Include(d => d.Owner)
            .Include(d => d.Versions).ThenInclude(v => v.CryptoMetadata)
            .FirstOrDefaultAsync(d => d.Id == id);

        if (doc is null) return NotFound();

        IsOwner = string.Equals(doc.OwnerId, user.Id, StringComparison.Ordinal);
        Versions = doc.Versions.OrderByDescending(v => v.VersionNumber).ToList();

        DocumentVersion? target = versionId.HasValue
            ? Versions.FirstOrDefault(v => v.Id == versionId.Value)
            : Versions.FirstOrDefault();

        if (target is null) return NotFound();

        if (!IsOwner && !await _docService.CanUserAccessVersionAsync(target.Id, user.Id))
        {
            return Forbid();
        }

        // For non-owners, show only versions they actually have active access to
        if (!IsOwner)
        {
            var accessible = new List<DocumentVersion>();
            foreach (var v in Versions)
            {
                if (await _docService.CanUserAccessVersionAsync(v.Id, user.Id))
                    accessible.Add(v);
            }
            Versions = accessible;
        }

        Doc = doc;
        SelectedVersion = target;

        if (IsOwner)
        {
            Shares = await _db.SharePermissions
                .AsNoTracking()
                .Include(s => s.RecipientUser)
                .Include(s => s.RecipientKeyRecord)
                .Where(s => s.DocumentVersionId == target.Id)
                .OrderByDescending(s => s.GrantedAtUtc)
                .ToListAsync();
        }

        return Page();
    }
}
