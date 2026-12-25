using System.ComponentModel.DataAnnotations;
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
public class UploadModel : PageModel
{
    private readonly ApplicationDbContext _db;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IDocumentService _docService;
    private readonly IAuditService _audit;
    private readonly IConfiguration _config;

    public UploadModel(ApplicationDbContext db, UserManager<ApplicationUser> userManager, IDocumentService docService, IAuditService audit, IConfiguration config)
    {
        _db = db;
        _userManager = userManager;
        _docService = docService;
        _audit = audit;
        _config = config;
    }

    [BindProperty(SupportsGet = true)]
    public Guid? ExistingDocumentId { get; set; }

    public string? ExistingDocumentTitle { get; set; }

    [BindProperty, StringLength(200)]
    public string Title { get; set; } = string.Empty;

    [BindProperty, StringLength(1000)]
    public string? Description { get; set; }

    [BindProperty, StringLength(80)]
    public string Category { get; set; } = "Diagnostic Report";

    [BindProperty, StringLength(500)]
    public string? VersionNote { get; set; }

    [BindProperty, Required]
    public IFormFile? UploadedFile { get; set; }

    public async Task<IActionResult> OnGetAsync()
    {
        if (ExistingDocumentId.HasValue)
        {
            var user = await _userManager.GetUserAsync(User);
            if (user is null) return Challenge();
            var doc = await _db.Documents.AsNoTracking().FirstOrDefaultAsync(d => d.Id == ExistingDocumentId.Value);
            if (doc is null) return NotFound();
            if (doc.OwnerId != user.Id)
            {
                var roles = await _userManager.GetRolesAsync(user);
                await _audit.LogAsync(
                    AuditEventTypes.UnauthorizedAccessDenied,
                    AuditOutcome.Denied,
                    $"Denied new version upload page for document {doc.Id}: requester is not the document owner.",
                    userId: user.Id,
                    userEmail: user.Email,
                    userRole: roles.FirstOrDefault(),
                    documentId: doc.Id,
                    ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString());
                return Forbid();
            }
            ExistingDocumentTitle = doc.Title;
            Title = doc.Title;
        }
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return Challenge();

        long maxBytes = _config.GetValue<long>("Storage:MaxFileSizeBytes", 26_214_400);
        if (UploadedFile is null || UploadedFile.Length == 0)
        {
            ModelState.AddModelError(nameof(UploadedFile), "Please select a non-empty file to upload.");
            return Page();
        }
        if (UploadedFile.Length > maxBytes)
        {
            ModelState.AddModelError(nameof(UploadedFile), $"File exceeds maximum allowed size of {maxBytes / (1024 * 1024)} MB.");
            return Page();
        }

        if (!ExistingDocumentId.HasValue && string.IsNullOrWhiteSpace(Title))
        {
            ModelState.AddModelError(nameof(Title), "A document title is required.");
            return Page();
        }

        byte[] fileBytes;
        using (var ms = new MemoryStream((int)Math.Min(UploadedFile.Length, int.MaxValue)))
        {
            await UploadedFile.CopyToAsync(ms);
            fileBytes = ms.ToArray();
        }

        var roles = await _userManager.GetRolesAsync(user);
        string? primaryRole = roles.FirstOrDefault(r => r is UserRoles.Doctor or UserRoles.LabStaff) ?? roles.FirstOrDefault();
        string? ip = HttpContext.Connection.RemoteIpAddress?.ToString();

        DocumentOperationResult result;
        if (ExistingDocumentId.HasValue)
        {
            result = await _docService.UploadNewVersionAsync(new UploadVersionRequest(
                ExistingDocumentId.Value, user.Id, UploadedFile.FileName, fileBytes, VersionNote, ip, primaryRole));
        }
        else
        {
            result = await _docService.UploadNewDocumentAsync(new UploadDocumentRequest(
                user.Id, Title, Description, Category, UploadedFile.FileName, fileBytes, VersionNote, ip, primaryRole));
        }

        if (!result.Success)
        {
            ModelState.AddModelError(string.Empty, result.ErrorMessage ?? "Upload failed.");
            if (ExistingDocumentId.HasValue)
            {
                ExistingDocumentTitle = await _db.Documents.Where(d => d.Id == ExistingDocumentId.Value).Select(d => d.Title).FirstOrDefaultAsync();
            }
            return Page();
        }

        TempData["StatusMessage"] = ExistingDocumentId.HasValue
            ? $"New encrypted version v{result.VersionNumber} uploaded and signed with ML-DSA-65."
            : "Document encrypted with AES-256-GCM, key encapsulated with ML-KEM-768, and signed with ML-DSA-65.";

        return RedirectToPage("/Documents/Details", new { id = result.DocumentId });
    }
}
