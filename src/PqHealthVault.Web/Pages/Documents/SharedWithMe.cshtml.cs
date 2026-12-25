using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;

namespace PqHealthVault.Web.Pages.Documents;

public class SharedWithMeModel : PageModel
{
    private readonly ApplicationDbContext _db;
    private readonly UserManager<ApplicationUser> _userManager;

    public SharedWithMeModel(ApplicationDbContext db, UserManager<ApplicationUser> userManager)
    {
        _db = db;
        _userManager = userManager;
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
            .Include(s => s.GrantedByUser)
            .Include(s => s.RecipientKeyRecord)
            .Where(s => s.RecipientUserId == user.Id)
            .OrderByDescending(s => s.GrantedAtUtc)
            .ToListAsync();
    }
}
