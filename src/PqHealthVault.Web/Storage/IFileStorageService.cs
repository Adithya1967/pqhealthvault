namespace PqHealthVault.Web.Storage;

/// <summary>
/// Abstraction for storing encrypted document blobs outside publicly accessible web directories.
/// Implementations can be swapped for cloud object storage (e.g., S3, Azure Blob Storage) without
/// modifying application or cryptographic services.
/// </summary>
public interface IFileStorageService
{
    string ProviderName { get; }
    Task<string> SaveEncryptedBlobAsync(Guid documentId, Guid versionId, byte[] ciphertext, CancellationToken cancellationToken = default);
    Task<byte[]> ReadEncryptedBlobAsync(string storageBlobKey, CancellationToken cancellationToken = default);
    Task<bool> ExistsAsync(string storageBlobKey, CancellationToken cancellationToken = default);
    Task DeleteBlobAsync(string storageBlobKey, CancellationToken cancellationToken = default);
    Task OverwriteBlobForTamperTestAsync(string storageBlobKey, byte[] tamperedBytes, CancellationToken cancellationToken = default);
}
