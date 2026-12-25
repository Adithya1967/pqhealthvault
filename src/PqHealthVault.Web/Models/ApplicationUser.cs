using Microsoft.AspNetCore.Identity;

namespace PqHealthVault.Web.Models;

public sealed class ApplicationUser : IdentityUser
{
    public string FullName { get; set; } = string.Empty;
    public string Department { get; set; } = "General";
    public bool IsActive { get; set; } = true;
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

    public ICollection<UserCryptoKey> CryptoKeys { get; set; } = new List<UserCryptoKey>();
    public ICollection<Document> OwnedDocuments { get; set; } = new List<Document>();
}
