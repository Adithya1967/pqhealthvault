using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;
using PqHealthVault.Web.Services;

namespace PqHealthVault.Web.Pages.Admin;

[Authorize(Policy = "RequireAdmin")]
public class UsersModel : PageModel
{
    private readonly ApplicationDbContext _db;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IAuditService _audit;

    public UsersModel(ApplicationDbContext db, UserManager<ApplicationUser> userManager, IAuditService audit)
    {
        _db = db;
        _userManager = userManager;
        _audit = audit;
    }

    public List<UserRow> Users { get; set; } = [];

    public sealed record UserRow(
        string UserId,
        string FullName,
        string Email,
        string Department,
        string Role,
        bool IsActive,
        bool HasActiveKem,
        bool HasActiveDsa,
        bool IsCurrentAdmin);

    public async Task OnGetAsync()
    {
        var currentAdmin = await _userManager.GetUserAsync(User);
        var users = await _db.Users.AsNoTracking()
            .Include(u => u.CryptoKeys)
            .OrderBy(u => u.FullName)
            .ToListAsync();

        var rows = new List<UserRow>();
        foreach (var u in users)
        {
            var roles = await _userManager.GetRolesAsync(u);
            rows.Add(new UserRow(
                u.Id, u.FullName, u.Email ?? "", u.Department,
                roles.FirstOrDefault() ?? "", u.IsActive,
                u.CryptoKeys.Any(k => k.Purpose == CryptoKeyPurpose.KeyEncapsulation && k.IsActive),
                u.CryptoKeys.Any(k => k.Purpose == CryptoKeyPurpose.DigitalSignature && k.IsActive),
                currentAdmin is not null && u.Id == currentAdmin.Id));
        }
        Users = rows;
    }

    public async Task<IActionResult> OnPostUpdateRoleAsync(string userId, string role)
    {
        if (!UserRoles.All.Contains(role, StringComparer.Ordinal))
        {
            TempData["ErrorMessage"] = "Invalid role selected.";
            return RedirectToPage();
        }

        var admin = await _userManager.GetUserAsync(User);
        var target = await _userManager.FindByIdAsync(userId);
        if (target is null) return NotFound();

        var currentRoles = await _userManager.GetRolesAsync(target);
        if (admin is not null && target.Id == admin.Id && role != UserRoles.Administrator)
        {
            TempData["ErrorMessage"] = "You cannot remove Administrator access from your own active account.";
            return RedirectToPage();
        }

        await _userManager.RemoveFromRolesAsync(target, currentRoles);
        await _userManager.AddToRoleAsync(target, role);

        await _audit.LogAsync(AuditEventTypes.AdminUserUpdated, AuditOutcome.Success,
            $"Administrator updated role for {target.Email} to {UserRoles.GetDisplayName(role)}.",
            userId: admin?.Id, userEmail: admin?.Email, userRole: UserRoles.Administrator,
            ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString());

        TempData["StatusMessage"] = $"Updated role for {target.Email} to {UserRoles.GetDisplayName(role)}.";
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostToggleActiveAsync(string userId)
    {
        var admin = await _userManager.GetUserAsync(User);
        var target = await _userManager.FindByIdAsync(userId);
        if (target is null) return NotFound();

        if (admin is not null && target.Id == admin.Id)
        {
            TempData["ErrorMessage"] = "You cannot disable your own active administrator account.";
            return RedirectToPage();
        }

        target.IsActive = !target.IsActive;
        await _userManager.UpdateAsync(target);

        await _audit.LogAsync(AuditEventTypes.AdminUserUpdated, AuditOutcome.Success,
            $"Administrator {(target.IsActive ? "enabled" : "disabled")} account {target.Email}.",
            userId: admin?.Id, userEmail: admin?.Email, userRole: UserRoles.Administrator,
            ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString());

        TempData["StatusMessage"] = $"Account {target.Email} is now {(target.IsActive ? "active" : "disabled")}.";
        return RedirectToPage();
    }
}
