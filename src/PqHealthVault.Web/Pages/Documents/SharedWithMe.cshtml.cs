using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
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
    public int AvailableCount { get; set; }
    public int AllCount { get; set; }
    public int ExpiredCount { get; set; }
    public int RevokedCount { get; set; }

    [BindProperty(SupportsGet = true)]
    public string Tab { get; set; } = "available";

    [BindProperty(SupportsGet = true)]
    public string Sort { get; set; } = "newest";

    public async Task OnGetAsync()
    {
        var user = await _userManager.GetUserAsync(User);
        if (user is null) return;
        DateTime now = DateTime.UtcNow;

        var all = await _db.SharePermissions
            .AsNoTracking()
            .Include(s => s.Document)
            .Include(s => s.DocumentVersion)
            .Include(s => s.GrantedByUser)
            .Include(s => s.RecipientKeyRecord)
            .Where(s => s.RecipientUserId == user.Id)
            .ToListAsync();

        bool IsAvailable(SharePermission s) =>
            s.Status == ShareStatus.Active && (s.ExpiresAtUtc == null || s.ExpiresAtUtc > now) && s.RecipientKeyRecord.IsActive;
        bool IsExpired(SharePermission s) =>
            s.Status == ShareStatus.Active && s.ExpiresAtUtc.HasValue && s.ExpiresAtUtc <= now;
        bool IsRevoked(SharePermission s) =>
            s.Status == ShareStatus.Revoked || !s.RecipientKeyRecord.IsActive;

        AllCount = all.Count;
        AvailableCount = all.Count(IsAvailable);
        ExpiredCount = all.Count(IsExpired);
        RevokedCount = all.Count(IsRevoked);

        IEnumerable<SharePermission> filtered = Tab switch
        {
            "all" => all,
            "expired" => all.Where(IsExpired),
            "revoked" => all.Where(IsRevoked),
            _ => all.Where(IsAvailable)
        };

        Shares = Sort switch
        {
            "oldest" => filtered.OrderBy(s => s.GrantedAtUtc).ToList(),
            "title" => filtered.OrderBy(s => s.Document.Title, StringComparer.OrdinalIgnoreCase).ToList(),
            _ => filtered.OrderByDescending(s => s.GrantedAtUtc).ToList()
        };
    }
}
