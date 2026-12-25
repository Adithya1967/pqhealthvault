using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PqHealthVault.Web.Models;
using PqHealthVault.Web.Services;

namespace PqHealthVault.Web.Pages.Account;

public class RegisterModel : PageModel
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly IKeyManagementService _keyMgmt;
    private readonly IAuditService _audit;

    public RegisterModel(
        UserManager<ApplicationUser> userManager,
        SignInManager<ApplicationUser> signInManager,
        IKeyManagementService keyMgmt,
        IAuditService audit)
    {
        _userManager = userManager;
        _signInManager = signInManager;
        _keyMgmt = keyMgmt;
        _audit = audit;
    }

    [BindProperty]
    public InputModel Input { get; set; } = new();

    public sealed class InputModel
    {
        [Required, StringLength(120, MinimumLength = 2), Display(Name = "Full Name")]
        public string FullName { get; set; } = string.Empty;

        [Required, StringLength(100), Display(Name = "Department / Unit")]
        public string Department { get; set; } = "General";

        [Required, EmailAddress, Display(Name = "Email Address")]
        public string Email { get; set; } = string.Empty;

        [Required, Display(Name = "Role")]
        public string Role { get; set; } = UserRoles.AuthorizedRecipient;

        [Required, StringLength(100, MinimumLength = 8), DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        [Required, DataType(DataType.Password), Compare(nameof(Password), ErrorMessage = "Passwords do not match."), Display(Name = "Confirm Password")]
        public string ConfirmPassword { get; set; } = string.Empty;
    }

    public void OnGet() { }

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ModelState.IsValid)
            return Page();

        // Strictly reject privileged roles from public self-registration
        if (!UserRoles.SelfAssignable.Contains(Input.Role, StringComparer.Ordinal))
        {
            ModelState.AddModelError("Input.Role", "Selected role cannot be assigned through public registration.");
            return Page();
        }

        string email = Input.Email.Trim();
        var user = new ApplicationUser
        {
            UserName = email,
            Email = email,
            FullName = Input.FullName.Trim(),
            Department = Input.Department.Trim(),
            IsActive = true,
            CreatedAtUtc = DateTime.UtcNow
        };

        var result = await _userManager.CreateAsync(user, Input.Password);
        if (!result.Succeeded)
        {
            foreach (var error in result.Errors)
                ModelState.AddModelError(string.Empty, error.Description);
            return Page();
        }

        await _userManager.AddToRoleAsync(user, Input.Role);
        await _keyMgmt.EnsureUserKeysAsync(user.Id);

        await _audit.LogAsync(
            AuditEventTypes.UserRegistered,
            AuditOutcome.Success,
            $"Registered user with role '{UserRoles.GetDisplayName(Input.Role)}' and generated protected ML-KEM-768 & ML-DSA-65 key pairs.",
            userId: user.Id, userEmail: user.Email, userRole: Input.Role,
            ipAddress: HttpContext.Connection.RemoteIpAddress?.ToString());

        await _signInManager.SignInAsync(user, isPersistent: false);
        TempData["StatusMessage"] = "Account created and post-quantum ML-KEM-768 & ML-DSA-65 key pairs provisioned securely.";
        return RedirectToPage("/Index");
    }
}
