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
    private readonly IAuditService _audit;

    public DetailsModel(ApplicationDbContext db, UserManager<ApplicationUser> userManager, IDocumentService docService, IAuditService audit)
    {
        _db = db;
        _userManager = userManager;
        _docService = docService;
        _audit = audit;
    }

    public enum IntegrityStatusKind
    {
        NeverVerified,
        Valid,
        Invalid,
        OperationalError
    }

    public sealed record IntegrityStatusView(
        IntegrityStatusKind Kind,
        string Heading,
        string Message,
        DateTime? CheckedAtUtc = null,
        double? ExecutionTimeMs = null,
        string? SourceLabel = null);

    public Document Doc { get; set; } = null!;
    public DocumentVersion SelectedVersion { get; set; } = null!;
    public List<DocumentVersion> Versions { get; set; } = [];
    public List<SharePermission> Shares { get; set; } = [];
    public List<AuditLog> ActivityLogs { get; set; } = [];
    public bool IsOwner { get; set; }
    public SignatureCheckResult? SignatureCheck { get; set; }
    public DateTime? SignatureCheckedAtUtc { get; set; }
    public IntegrityStatusView IntegrityStatus { get; set; } = new(
        IntegrityStatusKind.NeverVerified,
        "Integrity not yet verified",
        "Verify integrity to check the document's digital signature.");

    public async Task<IActionResult> OnGetAsync(Guid id, Guid? versionId = null)
    {
        return await LoadAsync(id, versionId, operationName: "document details view");
    }

    public async Task<IActionResult> OnPostVerifySignatureAsync(Guid id, Guid versionId)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return Challenge();
        var roles = await _userManager.GetRolesAsync(user);

        var loaded = await LoadAsync(id, versionId, operationName: "ML-DSA signature verification");
        if (loaded is not PageResult) return loaded;

        SignatureCheck = await _docService.VerifyVersionSignatureAsync(
            versionId, user.Id, user.Email, roles.FirstOrDefault(),
            HttpContext.Connection.RemoteIpAddress?.ToString());
        SignatureCheckedAtUtc = DateTime.UtcNow;

        // Build immediate banner directly from live result; persisted audit event matches on subsequent visits
        IntegrityStatus = SignatureCheck.Success
            ? SignatureCheck.IsValid
                ? new IntegrityStatusView(
                    IntegrityStatusKind.Valid,
                    "Last verification successful",
                    "ML-DSA-65 signature valid at last check. Downloads always perform a fresh verification.",
                    SignatureCheckedAtUtc,
                    SignatureCheck.ElapsedMs,
                    "On-demand verification")
                : new IntegrityStatusView(
                    IntegrityStatusKind.Invalid,
                    "Last integrity verification failed",
                    "Document failed its integrity check. Retrieval requires successful verification.",
                    SignatureCheckedAtUtc,
                    SignatureCheck.ElapsedMs,
                    "On-demand verification")
            : new IntegrityStatusView(
                IntegrityStatusKind.OperationalError,
                "Last verification could not be completed",
                SignatureCheck.Message,
                SignatureCheckedAtUtc,
                null,
                "Operational error");

        // Refresh activity list so the newly recorded verification event appears immediately
        ActivityLogs = await LoadActivityAsync(Doc.Id, user.Id, IsOwner);

        return Page();
    }

    private async Task<IActionResult> LoadAsync(Guid id, Guid? versionId, string operationName)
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
            var roles = await _userManager.GetRolesAsync(user);
            await _audit.LogAsync(
                AuditEventTypes.UnauthorizedAccessDenied,
                AuditOutcome.Denied,
                $"Denied {operationName} for document {doc.Id} v{target.VersionNumber}: user lacks active ownership or sharing permission.",
                userId: user.Id,
                userEmail: user.Email,
                userRole: roles.FirstOrDefault(),
                documentId: doc.Id,
                documentVersionId: target.Id,
                ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString());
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
                .Include(s => s.DocumentVersion)
                .Include(s => s.RecipientUser)
                .Include(s => s.RecipientKeyRecord)
                .Where(s => s.DocumentVersionId == target.Id)
                .OrderByDescending(s => s.GrantedAtUtc)
                .ToListAsync();
        }

        ActivityLogs = await LoadActivityAsync(doc.Id, user.Id, IsOwner);
        IntegrityStatus = await LoadLatestIntegrityStatusAsync(target.Id, user.Id, IsOwner);

        return Page();
    }

    private async Task<IntegrityStatusView> LoadLatestIntegrityStatusAsync(Guid documentVersionId, string userId, bool isOwner)
    {
        string[] applicableTypes =
        [
            AuditEventTypes.SignatureVerified,
            AuditEventTypes.SignatureVerificationFailed,
            AuditEventTypes.DocumentDownloaded,
            AuditEventTypes.DecryptionFailed
        ];

        var query = _db.AuditLogs.AsNoTracking()
            .Where(a => a.DocumentVersionId == documentVersionId && applicableTypes.Contains(a.EventType));

        if (!isOwner)
            query = query.Where(a => a.UserId == userId);

        var latest = await query
            .OrderByDescending(a => a.CreatedAtUtc)
            .ThenByDescending(a => a.Id)
            .FirstOrDefaultAsync();

        if (latest is null)
        {
            return new IntegrityStatusView(
                IntegrityStatusKind.NeverVerified,
                "Integrity not yet verified",
                "Verify integrity to check the document's digital signature.");
        }

        if (latest.Outcome == AuditOutcome.Success &&
            latest.EventType is AuditEventTypes.SignatureVerified or AuditEventTypes.DocumentDownloaded)
        {
            // Only report DurationMs as verification time when the event itself is an on-demand signature check.
            // DocumentDownloaded DurationMs is end-to-end download latency, so omit it here rather than mislabeling.
            double? verifyMs = latest.EventType == AuditEventTypes.SignatureVerified ? latest.DurationMs : null;
            string source = latest.EventType == AuditEventTypes.SignatureVerified
                ? "On-demand verification"
                : "Verified during download";

            return new IntegrityStatusView(
                IntegrityStatusKind.Valid,
                "Last verification successful",
                "ML-DSA-65 signature valid at last check. Downloads always perform a fresh verification.",
                latest.CreatedAtUtc,
                verifyMs,
                source);
        }

        // Distinguish operational errors (missing key, unreadable artifact) from tampering/invalid signature
        bool isOperationalError =
            latest.EventType == AuditEventTypes.SignatureVerificationFailed &&
            (latest.Details.Contains("Verification unavailable", StringComparison.OrdinalIgnoreCase) ||
             latest.Details.Contains("signer public key", StringComparison.OrdinalIgnoreCase) && latest.Details.Contains("not found", StringComparison.OrdinalIgnoreCase) ||
             latest.Details.Contains("could not be read", StringComparison.OrdinalIgnoreCase));

        if (isOperationalError)
        {
            return new IntegrityStatusView(
                IntegrityStatusKind.OperationalError,
                "Last verification could not be completed",
                latest.Details,
                latest.CreatedAtUtc,
                null,
                "Operational error");
        }

        return new IntegrityStatusView(
            IntegrityStatusKind.Invalid,
            "Last integrity verification failed",
            "Document failed its integrity check. Retrieval requires successful verification.",
            latest.CreatedAtUtc,
            latest.EventType == AuditEventTypes.SignatureVerificationFailed ? latest.DurationMs : null,
            latest.EventType == AuditEventTypes.DecryptionFailed ? "Authenticated decryption failure" : "Signature check failed");
    }

    private Task<List<AuditLog>> LoadActivityAsync(Guid documentId, string userId, bool isOwner)
    {
        var query = _db.AuditLogs.AsNoTracking()
            .Where(a => a.DocumentId == documentId);

        if (!isOwner)
            query = query.Where(a => a.UserId == userId);

        return query
            .OrderByDescending(a => a.CreatedAtUtc)
            .Take(50)
            .ToListAsync();
    }
}
