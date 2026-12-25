namespace PqHealthVault.Web.Models;

public sealed class Document
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string OwnerId { get; set; } = string.Empty;
    public ApplicationUser Owner { get; set; } = null!;

    public string Title { get; set; } = string.Empty;
    public string? Description { get; set; }
    public string Category { get; set; } = "Diagnostic Report";
    public int CurrentVersionNumber { get; set; } = 1;
    public bool IsArchived { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;

    public ICollection<DocumentVersion> Versions { get; set; } = new List<DocumentVersion>();
    public ICollection<SharePermission> SharePermissions { get; set; } = new List<SharePermission>();
}

public sealed class DocumentVersion
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid DocumentId { get; set; }
    public Document Document { get; set; } = null!;

    public int VersionNumber { get; set; }
    public string UploadedByUserId { get; set; } = string.Empty;
    public ApplicationUser UploadedByUser { get; set; } = null!;

    public string OriginalFileName { get; set; } = string.Empty;
    public string SafeFileExtension { get; set; } = string.Empty;
    public string ContentType { get; set; } = "application/octet-stream";

    public long OriginalSizeBytes { get; set; }
    public long CiphertextSizeBytes { get; set; }
    public string StorageBlobKey { get; set; } = string.Empty;
    public string StorageProvider { get; set; } = string.Empty;

    public bool IsCurrent { get; set; } = true;
    public string? VersionNote { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

    public CryptoMetadata? CryptoMetadata { get; set; }
    public ICollection<RecipientKeyRecord> RecipientKeyRecords { get; set; } = new List<RecipientKeyRecord>();
    public ICollection<SharePermission> SharePermissions { get; set; } = new List<SharePermission>();
}

public sealed class CryptoMetadata
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid DocumentVersionId { get; set; }
    public DocumentVersion DocumentVersion { get; set; } = null!;

    public string AeadAlgorithm { get; set; } = string.Empty;
    public string KemAlgorithm { get; set; } = string.Empty;
    public string DsaAlgorithm { get; set; } = string.Empty;
    public string KdfAlgorithm { get; set; } = string.Empty;
    public string CanonicalVersion { get; set; } = string.Empty;

    public byte[] AesNonce { get; set; } = [];
    public byte[] AesAuthTag { get; set; } = [];
    public byte[] AadHashSha256 { get; set; } = [];
    public byte[] CiphertextHashSha256 { get; set; } = [];

    public string SignerUserId { get; set; } = string.Empty;
    public string SignerKeyId { get; set; } = string.Empty;
    public byte[] SignatureBytes { get; set; } = [];

    public int MetadataOverheadBytes { get; set; }
    public long CreatedAtUtcTicks { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
}

/// <summary>
/// Recipient-specific ML-KEM encapsulation and AES-256-GCM-wrapped DEK record.
/// Sharing creates a new RecipientKeyRecord referencing the same encrypted document blob.
/// </summary>
public sealed class RecipientKeyRecord
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid DocumentVersionId { get; set; }
    public DocumentVersion DocumentVersion { get; set; } = null!;

    public string RecipientUserId { get; set; } = string.Empty;
    public ApplicationUser RecipientUser { get; set; } = null!;

    public string RecipientKemKeyId { get; set; } = string.Empty;
    public string KemAlgorithm { get; set; } = string.Empty;
    public byte[] KemCiphertext { get; set; } = [];

    public string KdfAlgorithm { get; set; } = string.Empty;
    public byte[] HkdfSalt { get; set; } = [];
    public string HkdfInfoContext { get; set; } = string.Empty;

    public string KeyWrapAlgorithm { get; set; } = string.Empty;
    public byte[] WrappedDek { get; set; } = [];
    public byte[] WrapNonce { get; set; } = [];
    public byte[] WrapAuthTag { get; set; } = [];

    public bool IsOwnerRecord { get; set; }
    public bool IsActive { get; set; } = true;
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? RevokedAtUtc { get; set; }
}

public sealed class SharePermission
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid DocumentId { get; set; }
    public Document Document { get; set; } = null!;

    public Guid DocumentVersionId { get; set; }
    public DocumentVersion DocumentVersion { get; set; } = null!;

    public Guid RecipientKeyRecordId { get; set; }
    public RecipientKeyRecord RecipientKeyRecord { get; set; } = null!;

    public string GrantedByUserId { get; set; } = string.Empty;
    public ApplicationUser GrantedByUser { get; set; } = null!;

    public string RecipientUserId { get; set; } = string.Empty;
    public ApplicationUser RecipientUser { get; set; } = null!;

    public string AccessLevel { get; set; } = "Download";
    public ShareStatus Status { get; set; } = ShareStatus.Active;
    public string? Notes { get; set; }

    public DateTime GrantedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? ExpiresAtUtc { get; set; }
    public DateTime? RevokedAtUtc { get; set; }
    public string? RevokedByUserId { get; set; }
}
