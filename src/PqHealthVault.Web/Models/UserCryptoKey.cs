namespace PqHealthVault.Web.Models;

/// <summary>
/// Stores a user's post-quantum public key and AES-256-GCM-protected private key.
/// Raw/unprotected private keys are never stored in the database.
/// </summary>
public sealed class UserCryptoKey
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string KeyId { get; set; } = string.Empty;
    public string UserId { get; set; } = string.Empty;
    public ApplicationUser User { get; set; } = null!;

    public CryptoKeyPurpose Purpose { get; set; }
    public string Algorithm { get; set; } = string.Empty;

    public byte[] PublicKeyBytes { get; set; } = [];
    public string PublicKeyFingerprint { get; set; } = string.Empty;

    // Protected private key envelope (never exposed to views, logs, or API responses)
    public byte[] ProtectedPrivateKeyBytes { get; set; } = [];
    public byte[] PrivateKeyNonce { get; set; } = [];
    public byte[] PrivateKeyAuthTag { get; set; } = [];
    public string ProtectionAlgorithm { get; set; } = string.Empty;

    public bool IsActive { get; set; } = true;
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? RotatedAtUtc { get; set; }
}
