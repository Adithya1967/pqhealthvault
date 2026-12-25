using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PqHealthVault.Web.Models;
using PqHealthVault.Web.Services;

namespace PqHealthVault.Web.Pages.Account;

public class ManageModel : PageModel
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly IKeyManagementService _keyMgmt;

    public ManageModel(UserManager<ApplicationUser> userManager, SignInManager<ApplicationUser> signInManager, IKeyManagementService keyMgmt)
    {
        _userManager = userManager;
        _signInManager = signInManager;
        _keyMgmt = keyMgmt;
    }

    public string FullName { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string Department { get; set; } = string.Empty;
    public string DisplayRole { get; set; } = string.Empty;
    public DateTime CreatedAtUtc { get; set; }
    public IReadOnlyList<UserCryptoKey> Keys { get; set; } = [];

    [BindProperty]
    public PasswordInputModel PasswordInput { get; set; } = new();

    public sealed class PasswordInputModel
    {
        [Required, DataType(DataType.Password), Display(Name = "Current Password")]
        public string CurrentPassword { get; set; } = string.Empty;

        [Required, StringLength(100, MinimumLength = 8), DataType(DataType.Password), Display(Name = "New Password")]
        public string NewPassword { get; set; } = string.Empty;

        [Required, DataType(DataType.Password), Compare(nameof(NewPassword)), Display(Name = "Confirm New Password")]
        public string ConfirmPassword { get; set; } = string.Empty;
    }

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return NotFound();

        await LoadProfileAsync(user);
        return Page();
    }

    public async Task<IActionResult> OnPostChangePasswordAsync()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return NotFound();

        if (!ModelState.IsValid)
        {
            await LoadProfileAsync(user);
            return Page();
        }

        var result = await _userManager.ChangePasswordAsync(user, PasswordInput.CurrentPassword, PasswordInput.NewPassword);
        if (!result.Succeeded)
        {
            foreach (var err in result.Errors)
                ModelState.AddModelError(string.Empty, err.Description);
            await LoadProfileAsync(user);
            return Page();
        }

        await _signInManager.RefreshSignInAsync(user);
        TempData["StatusMessage"] = "Password updated successfully.";
        return RedirectToPage();
    }

    private async Task LoadProfileAsync(ApplicationUser user)
    {
        await _keyMgmt.EnsureUserKeysAsync(user.Id);
        FullName = user.FullName;
        Email = user.Email ?? string.Empty;
        Department = user.Department;
        CreatedAtUtc = user.CreatedAtUtc;
        var roles = await _userManager.GetRolesAsync(user);
        DisplayRole = UserRoles.GetDisplayName(roles.FirstOrDefault());
        Keys = await _keyMgmt.GetUserKeysPublicInfoAsync(user.Id);
    }
}
