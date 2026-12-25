using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PqHealthVault.Web.Models;
using PqHealthVault.Web.Services;

namespace PqHealthVault.Web.Pages.Documents;

public class DownloadModel : PageModel
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IDocumentService _docService;

    public DownloadModel(UserManager<ApplicationUser> userManager, IDocumentService docService)
    {
        _userManager = userManager;
        _docService = docService;
    }

    public string ErrorMessage { get; set; } = string.Empty;
    public bool IsIntegrityFailure { get; set; }

    public async Task<IActionResult> OnGetAsync(Guid versionId)
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return Challenge();
        var roles = await _userManager.GetRolesAsync(user);

        DownloadDocumentResult result = await _docService.DownloadDocumentVersionAsync(
            versionId, user.Id, user.Email, roles.FirstOrDefault(),
            HttpContext.Connection.RemoteIpAddress?.ToString());

        if (!result.Success || result.Plaintext is null)
        {
            if (result.IsUnauthorized)
            {
                Response.StatusCode = StatusCodes.Status403Forbidden;
                ErrorMessage = result.ErrorMessage ?? "Access denied.";
                return Page();
            }

            Response.StatusCode = result.IsIntegrityFailure
                ? StatusCodes.Status409Conflict
                : StatusCodes.Status404NotFound;
            IsIntegrityFailure = result.IsIntegrityFailure;
            ErrorMessage = result.ErrorMessage ?? "Unable to download document.";
            return Page();
        }

        // Prevent caching or MIME-sniffing of decrypted medical files
        Response.Headers.CacheControl = "no-store, no-cache, must-revalidate";
        Response.Headers.Pragma = "no-cache";
        Response.Headers["X-Content-Type-Options"] = "nosniff";
        Response.Headers["X-PQHV-Signature-Verified"] = result.SignatureVerified ? "ML-DSA-65-VALID" : "FALSE";

        return File(result.Plaintext, result.ContentType ?? "application/octet-stream", result.FileName ?? "document.bin");
    }
}
