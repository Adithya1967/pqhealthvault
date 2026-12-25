using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PqHealthVault.Web.Models;
using PqHealthVault.Web.Services;

namespace PqHealthVault.Web.Pages.Account;

public class LoginModel : PageModel
{
    private readonly SignInManager<ApplicationUser> _signInManager;
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IKeyManagementService _keyMgmt;
    private readonly IAuditService _audit;
    private readonly IConfiguration _config;

    public LoginModel(
        SignInManager<ApplicationUser> signInManager,
        UserManager<ApplicationUser> userManager,
        IKeyManagementService keyMgmt,
        IAuditService audit,
        IConfiguration config)
    {
        _signInManager = signInManager;
        _userManager = userManager;
        _keyMgmt = keyMgmt;
        _audit = audit;
        _config = config;
    }

    [BindProperty]
    public InputModel Input { get; set; } = new();

    public string? ReturnUrl { get; set; }
    public bool ShowDemoHint => _config.GetValue<bool>("Security:SeedDemoData", false);

    public sealed class InputModel
    {
        [Required, EmailAddress]
        public string Email { get; set; } = string.Empty;

        [Required, DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        [Display(Name = "Remember me")]
        public bool RememberMe { get; set; }
    }

    public void OnGet(string? returnUrl = null)
    {
        ReturnUrl = returnUrl ?? Url.Content("~/");
    }

    public async Task<IActionResult> OnPostAsync(string? returnUrl = null)
    {
        returnUrl ??= Url.Content("~/");
        if (!ModelState.IsValid)
            return Page();

        string? ip = HttpContext.Connection.RemoteIpAddress?.ToString();
        var user = await _userManager.FindByEmailAsync(Input.Email.Trim());
        if (user is not null && !user.IsActive)
        {
            await _audit.LogAsync(AuditEventTypes.LoginFailed, AuditOutcome.Denied,
                "Sign-in rejected: account is disabled.",
                userId: user.Id, userEmail: user.Email, ipAddress: ip);
            ModelState.AddModelError(string.Empty, "This account has been deactivated by an administrator.");
            return Page();
        }

        var result = await _signInManager.PasswordSignInAsync(
            Input.Email.Trim(), Input.Password, Input.RememberMe, lockoutOnFailure: true);

        if (result.Succeeded && user is not null)
        {
            await _keyMgmt.EnsureUserKeysAsync(user.Id);
            var roles = await _userManager.GetRolesAsync(user);
            await _audit.LogAsync(AuditEventTypes.LoginSucceeded, AuditOutcome.Success,
                "Authenticated user signed in.",
                userId: user.Id, userEmail: user.Email, userRole: roles.FirstOrDefault(), ipAddress: ip);

            return LocalRedirect(returnUrl);
        }

        if (result.IsLockedOut)
        {
            await _audit.LogAsync(AuditEventTypes.LoginFailed, AuditOutcome.Denied,
                "Account temporarily locked out due to repeated failed sign-in attempts.",
                userEmail: Input.Email.Trim(), ipAddress: ip);
            ModelState.AddModelError(string.Empty, "Account is temporarily locked out. Please try again in 10 minutes.");
            return Page();
        }

        await _audit.LogAsync(AuditEventTypes.LoginFailed, AuditOutcome.Failed,
            "Invalid email or password submitted.",
            userEmail: Input.Email.Trim(), ipAddress: ip);
        ModelState.AddModelError(string.Empty, "Invalid email or password.");
        return Page();
    }
}
