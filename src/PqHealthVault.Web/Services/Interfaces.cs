using PqHealthVault.Web.Models;

namespace PqHealthVault.Web.Services;

public sealed record FileValidationResult(
    bool IsValid,
    string? ErrorMessage,
    string SanitizedFileName,
    string SafeExtension,
    string ContentType);

public sealed record UploadDocumentRequest(
    string OwnerUserId,
    string Title,
    string? Description,
    string Category,
    string OriginalFileName,
    byte[] FileBytes,
    string? VersionNote,
    string? IpAddress,
    string? UserRole);

public sealed record UploadVersionRequest(
    Guid DocumentId,
    string UploaderUserId,
    string OriginalFileName,
    byte[] FileBytes,
    string? VersionNote,
    string? IpAddress,
    string? UserRole);

public sealed record DocumentOperationResult(
    bool Success,
    string? ErrorMessage,
    Guid? DocumentId = null,
    Guid? VersionId = null,
    int VersionNumber = 0);

public sealed record DownloadDocumentResult(
    bool Success,
    bool IsUnauthorized,
    bool IsIntegrityFailure,
    string? ErrorMessage,
    byte[]? Plaintext = null,
    string? FileName = null,
    string? ContentType = null,
    int VersionNumber = 0,
    bool SignatureVerified = false);

public sealed record SignatureCheckResult(
    bool Success,
    bool IsValid,
    string Message,
    string Algorithm,
    string SignerKeyId,
    double ElapsedMs);

public sealed record ShareDocumentResult(
    bool Success,
    string? ErrorMessage,
    Guid? SharePermissionId = null);

public sealed record PerformanceSummaryRow(
    string OperationType,
    string Algorithm,
    bool IsEndToEnd,
    int SampleCount,
    double MeanMs,
    double MinMs,
    double MaxMs,
    double AvgInputBytes,
    double AvgOverheadBytes);

public sealed record BenchmarkRunSummary(
    int OperationsRecorded,
    double TotalDurationMs,
    IReadOnlyList<BenchmarkSizeResult> SizeResults);

public sealed record BenchmarkSizeResult(
    string Label,
    long PayloadBytes,
    long CiphertextBytes,
    long MetadataOverheadBytes,
    double AesEncryptMs,
    double AesDecryptMs,
    double MlKemKeyGenMs,
    double MlKemEncapsMs,
    double MlKemDecapsMs,
    double HkdfDeriveMs,
    double MlDsaKeyGenMs,
    double MlDsaSignMs,
    double MlDsaVerifyMs);

public interface IFileValidationService
{
    FileValidationResult Validate(string originalFileName, ReadOnlySpan<byte> fileBytes);
}

public interface IAuditService
{
    Task LogAsync(
        string eventType,
        AuditOutcome outcome,
        string details,
        string? userId = null,
        string? userEmail = null,
        string? userRole = null,
        Guid? documentId = null,
        Guid? documentVersionId = null,
        string? ipAddress = null,
        double? durationMs = null,
        CancellationToken cancellationToken = default);
}

public interface IPerformanceService
{
    Task RecordAsync(
        string operationType,
        string algorithm,
        double elapsedMs,
        long elapsedMicroseconds,
        long inputSizeBytes,
        long outputSizeBytes,
        long overheadBytes = 0,
        bool isEndToEnd = false,
        string outcome = "Success",
        Guid? documentId = null,
        Guid? documentVersionId = null,
        string? userId = null,
        string? notes = null,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<PerformanceSummaryRow>> GetSummaryAsync(CancellationToken cancellationToken = default);
    Task<BenchmarkRunSummary> RunSyntheticBenchmarkAsync(string? triggeredByUserId, CancellationToken cancellationToken = default);
}

public interface IKeyManagementService
{
    Task EnsureUserKeysAsync(string userId, CancellationToken cancellationToken = default);
    Task<UserCryptoKey?> GetActiveKeyAsync(string userId, CryptoKeyPurpose purpose, CancellationToken cancellationToken = default);
    Task<UserCryptoKey?> GetKeyByKeyIdAsync(string keyId, CancellationToken cancellationToken = default);
    Task<byte[]> RecoverPrivateKeyAsync(UserCryptoKey key, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<UserCryptoKey>> GetUserKeysPublicInfoAsync(string userId, CancellationToken cancellationToken = default);
}

public interface IDocumentService
{
    Task<DocumentOperationResult> UploadNewDocumentAsync(UploadDocumentRequest request, CancellationToken cancellationToken = default);
    Task<DocumentOperationResult> UploadNewVersionAsync(UploadVersionRequest request, CancellationToken cancellationToken = default);
    Task<DownloadDocumentResult> DownloadDocumentVersionAsync(
        Guid documentVersionId,
        string requestingUserId,
        string? requestingUserEmail,
        string? requestingUserRole,
        string? ipAddress,
        CancellationToken cancellationToken = default);
    Task<SignatureCheckResult> VerifyVersionSignatureAsync(
        Guid documentVersionId,
        string requestingUserId,
        string? requestingUserEmail,
        string? requestingUserRole,
        string? ipAddress,
        CancellationToken cancellationToken = default);
    Task<bool> CanUserAccessVersionAsync(Guid documentVersionId, string userId, CancellationToken cancellationToken = default);
}

public interface ISharingService
{
    Task<ShareDocumentResult> ShareVersionAsync(
        Guid documentVersionId,
        string ownerUserId,
        string recipientUserId,
        string? notes,
        DateTime? expiresAtUtc,
        string? ipAddress,
        string? ownerRole,
        CancellationToken cancellationToken = default);

    Task<ShareDocumentResult> RevokeShareAsync(
        Guid sharePermissionId,
        string requestingUserId,
        string? requestingUserRole,
        string? ipAddress,
        CancellationToken cancellationToken = default);
}
