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

    public async Task OnGetAsync()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return;

        Shares = await _db.SharePermissions
            .AsNoTracking()
            .Include(s => s.Document)
            .Include(s => s.DocumentVersion)
            .Include(s => s.RecipientUser)
            .Include(s => s.RecipientKeyRecord)
            .Where(s => s.Document.OwnerId == user.Id)
            .OrderBy(s => s.Status)
            .ThenByDescending(s => s.GrantedAtUtc)
            .ToListAsync();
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
            TempData["StatusMessage"] = "Sharing permission revoked. Future server-mediated downloads are blocked.";
        else
            TempData["ErrorMessage"] = result.ErrorMessage ?? "Could not revoke permission.";

        return RedirectToPage();
    }
}
