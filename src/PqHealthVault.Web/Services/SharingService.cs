using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Cryptography;
using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;
using PqHealthVault.Web.Storage;

namespace PqHealthVault.Web.Services;

public sealed class SharingService : ISharingService
{
    private readonly ApplicationDbContext _db;
    private readonly IMlKemService _mlKem;
    private readonly IMlDsaService _mlDsa;
    private readonly IHkdfService _hkdf;
    private readonly IKeyWrappingService _keyWrap;
    private readonly IKeyManagementService _keyMgmt;
    private readonly IFileStorageService _storage;
    private readonly IAuditService _audit;
    private readonly IPerformanceService _perf;
    private readonly ILogger<SharingService> _logger;

    public SharingService(
        ApplicationDbContext db,
        IMlKemService mlKem,
        IMlDsaService mlDsa,
        IHkdfService hkdf,
        IKeyWrappingService keyWrap,
        IKeyManagementService keyMgmt,
        IFileStorageService storage,
        IAuditService audit,
        IPerformanceService perf,
        ILogger<SharingService> logger)
    {
        _db = db;
        _mlKem = mlKem;
        _mlDsa = mlDsa;
        _hkdf = hkdf;
        _keyWrap = keyWrap;
        _keyMgmt = keyMgmt;
        _storage = storage;
        _audit = audit;
        _perf = perf;
        _logger = logger;
    }

    public async Task<ShareDocumentResult> ShareVersionAsync(
        Guid documentVersionId,
        string ownerUserId,
        string recipientUserId,
        string? notes,
        DateTime? expiresAtUtc,
        string? ipAddress,
        string? ownerRole,
        CancellationToken cancellationToken = default)
    {
        long totalStart = Stopwatch.GetTimestamp();

        if (string.Equals(ownerUserId, recipientUserId, StringComparison.Ordinal))
            return new ShareDocumentResult(false, "You already own this document and cannot share it with yourself.");

        var version = await _db.DocumentVersions
            .Include(v => v.Document)
            .Include(v => v.CryptoMetadata)
            .Include(v => v.RecipientKeyRecords)
            .FirstOrDefaultAsync(v => v.Id == documentVersionId, cancellationToken);

        if (version?.CryptoMetadata is null)
            return new ShareDocumentResult(false, "Document version not found.");

        // Strict owner-only sharing check
        if (!string.Equals(version.Document.OwnerId, ownerUserId, StringComparison.Ordinal))
        {
            await _audit.LogAsync(AuditEventTypes.UnauthorizedAccessDenied, AuditOutcome.Denied,
                $"Share denied for '{version.Document.Title}' v{version.VersionNumber}: requester is not the owner.",
                userId: ownerUserId, userRole: ownerRole, documentId: version.DocumentId,
                documentVersionId: version.Id, ipAddress: ipAddress, cancellationToken: cancellationToken);
            return new ShareDocumentResult(false, "Only the document owner can share this document.");
        }

        var recipient = await _db.Users.FirstOrDefaultAsync(u => u.Id == recipientUserId && u.IsActive, cancellationToken);
        if (recipient is null)
            return new ShareDocumentResult(false, "Selected recipient account was not found or is inactive.");

        if (expiresAtUtc.HasValue && expiresAtUtc.Value <= DateTime.UtcNow)
            return new ShareDocumentResult(false, "Expiration date must be in the future.");

        bool alreadyActive = await _db.SharePermissions.AnyAsync(s =>
            s.DocumentVersionId == documentVersionId &&
            s.RecipientUserId == recipientUserId &&
            s.Status == ShareStatus.Active &&
            (s.ExpiresAtUtc == null || s.ExpiresAtUtc > DateTime.UtcNow),
            cancellationToken);

        if (alreadyActive)
            return new ShareDocumentResult(false, $"This document version is already actively shared with {recipient.FullName}.");

        RecipientKeyRecord? ownerKeyRecord = version.RecipientKeyRecords
            .FirstOrDefault(r => r.RecipientUserId == ownerUserId && r.IsOwnerRecord && r.IsActive);

        if (ownerKeyRecord is null)
            return new ShareDocumentResult(false, "Owner key-access record is missing for this document version.");

        byte[]? ownerPrivKey = null;
        byte[]? ownerSharedSecret = null;
        byte[]? ownerKek = null;
        byte[]? dek = null;
        byte[]? rcptSharedSecret = null;
        byte[]? rcptKek = null;

        try
        {
            // Verify original ML-DSA signature before re-wrapping the DEK for a new recipient
            CryptoMetadata meta = version.CryptoMetadata;
            UserCryptoKey? signerKey = await _keyMgmt.GetKeyByKeyIdAsync(meta.SignerKeyId, cancellationToken);
            if (signerKey is null)
                return new ShareDocumentResult(false, "Cannot share: signer verification key is missing.");

            byte[] ciphertext = await _storage.ReadEncryptedBlobAsync(version.StorageBlobKey, cancellationToken);
            byte[] aad = CanonicalMetadataBuilder.BuildDocumentAad(new CanonicalAadInput(
                version.DocumentId, version.Id, version.VersionNumber, version.Document.OwnerId,
                version.ContentType, version.SafeFileExtension, version.OriginalSizeBytes));
            byte[] sigPayload = CanonicalMetadataBuilder.BuildSignaturePayload(new CanonicalSignatureInput(
                version.DocumentId, version.Id, version.VersionNumber, meta.SignerUserId, meta.SignerKeyId,
                meta.KemAlgorithm, meta.DsaAlgorithm, meta.AeadAlgorithm, meta.KdfAlgorithm,
                meta.AesNonce, meta.AesAuthTag,
                CanonicalMetadataBuilder.ComputeSha256(aad),
                CanonicalMetadataBuilder.ComputeSha256(ciphertext),
                meta.CreatedAtUtcTicks, version.OriginalSizeBytes, version.ContentType));

            if (!_mlDsa.Verify(signerKey.PublicKeyBytes, sigPayload, meta.SignatureBytes).IsValid)
            {
                await _audit.LogAsync(AuditEventTypes.SignatureVerificationFailed, AuditOutcome.Failed,
                    $"Blocked sharing of '{version.Document.Title}' v{version.VersionNumber}: original ML-DSA signature check failed.",
                    userId: ownerUserId, userRole: ownerRole, documentId: version.DocumentId,
                    documentVersionId: version.Id, ipAddress: ipAddress, cancellationToken: cancellationToken);
                return new ShareDocumentResult(false, "Sharing blocked: original ML-DSA signature verification failed.");
            }

            // Step 3: Recover DEK through owner's authorized ML-KEM key record
            UserCryptoKey ownerKemKey = await _keyMgmt.GetKeyByKeyIdAsync(ownerKeyRecord.RecipientKemKeyId, cancellationToken)
                ?? throw new InvalidOperationException("Owner ML-KEM key missing.");
            ownerPrivKey = await _keyMgmt.RecoverPrivateKeyAsync(ownerKemKey, cancellationToken);
            MlKemDecapsulationResult ownerDecaps = _mlKem.Decapsulate(ownerPrivKey, ownerKeyRecord.KemCiphertext);
            ownerSharedSecret = ownerDecaps.SharedSecret;

            HkdfDeriveResult ownerHkdf = _hkdf.DeriveKey(
                ownerSharedSecret, ownerKeyRecord.HkdfSalt, Encoding.UTF8.GetBytes(ownerKeyRecord.HkdfInfoContext));
            ownerKek = ownerHkdf.DerivedKey;

            byte[] ownerWrapAad = CanonicalMetadataBuilder.BuildWrapAad(
                version.DocumentId, version.Id, ownerUserId, ownerKeyRecord.RecipientKemKeyId, isOwnerRecord: true);
            AesGcmDecryptionResult unwrapped = _keyWrap.UnwrapDek(
                ownerKeyRecord.WrappedDek, ownerKek, ownerKeyRecord.WrapNonce, ownerKeyRecord.WrapAuthTag, ownerWrapAad);
            dek = unwrapped.Plaintext;

            // Step 4: Ensure recipient has an active ML-KEM public key and encapsulate a fresh shared secret
            await _keyMgmt.EnsureUserKeysAsync(recipientUserId, cancellationToken);
            UserCryptoKey recipientKemKey = await _keyMgmt.GetActiveKeyAsync(recipientUserId, CryptoKeyPurpose.KeyEncapsulation, cancellationToken)
                ?? throw new InvalidOperationException("Recipient ML-KEM public key missing.");

            MlKemEncapsulationResult rcptEncaps = _mlKem.Encapsulate(recipientKemKey.PublicKeyBytes);
            rcptSharedSecret = rcptEncaps.SharedSecret;

            // Step 5: Derive recipient-specific KEK via HKDF-SHA256 with unique salt and recipient-bound info
            byte[] rcptSalt = _hkdf.GenerateSalt();
            string rcptInfoStr = CanonicalMetadataBuilder.BuildHkdfInfoString(version.DocumentId, version.Id, recipientUserId, recipientKemKey.KeyId);
            HkdfDeriveResult rcptHkdf = _hkdf.DeriveKey(rcptSharedSecret, rcptSalt, Encoding.UTF8.GetBytes(rcptInfoStr));
            rcptKek = rcptHkdf.DerivedKey;

            // Step 6: Protect existing DEK using authenticated AES-256-GCM wrap (distinct nonce)
            byte[] rcptWrapAad = CanonicalMetadataBuilder.BuildWrapAad(
                version.DocumentId, version.Id, recipientUserId, recipientKemKey.KeyId, isOwnerRecord: false);
            KeyWrapResult rcptWrap = _keyWrap.WrapDek(dek, rcptKek, rcptWrapAad);

            // Step 7: Create recipient-specific key record & sharing permission (single encrypted file blob!)
            var recipientRecord = new RecipientKeyRecord
            {
                Id = Guid.NewGuid(),
                DocumentVersionId = version.Id,
                RecipientUserId = recipientUserId,
                RecipientKemKeyId = recipientKemKey.KeyId,
                KemAlgorithm = rcptEncaps.Algorithm,
                KemCiphertext = rcptEncaps.Ciphertext,
                KdfAlgorithm = rcptHkdf.Algorithm,
                HkdfSalt = rcptSalt,
                HkdfInfoContext = rcptInfoStr,
                KeyWrapAlgorithm = CryptographicConstants.KeyWrapAlgorithm,
                WrappedDek = rcptWrap.WrappedKey,
                WrapNonce = rcptWrap.Nonce,
                WrapAuthTag = rcptWrap.AuthTag,
                IsOwnerRecord = false,
                IsActive = true,
                CreatedAtUtc = DateTime.UtcNow
            };

            var permission = new SharePermission
            {
                Id = Guid.NewGuid(),
                DocumentId = version.DocumentId,
                DocumentVersionId = version.Id,
                RecipientKeyRecordId = recipientRecord.Id,
                GrantedByUserId = ownerUserId,
                RecipientUserId = recipientUserId,
                AccessLevel = "Download",
                Status = ShareStatus.Active,
                Notes = string.IsNullOrWhiteSpace(notes) ? null : notes.Trim(),
                GrantedAtUtc = DateTime.UtcNow,
                ExpiresAtUtc = expiresAtUtc
            };

            _db.RecipientKeyRecords.Add(recipientRecord);
            _db.SharePermissions.Add(permission);
            await _db.SaveChangesAsync(cancellationToken);

            TimeSpan totalElapsed = Stopwatch.GetElapsedTime(totalStart);

            // Step 8: Record metrics & audit
            await _perf.RecordAsync("ML-KEM Encapsulate", rcptEncaps.Algorithm, rcptEncaps.ElapsedMs, rcptEncaps.ElapsedMicroseconds,
                recipientKemKey.PublicKeyBytes.LongLength, rcptEncaps.Ciphertext.LongLength, rcptEncaps.Ciphertext.LongLength,
                documentId: version.DocumentId, documentVersionId: version.Id, userId: ownerUserId,
                notes: "Recipient share key encapsulation", cancellationToken: cancellationToken);
            await _perf.RecordAsync("HKDF-SHA256 Derive", rcptHkdf.Algorithm, rcptHkdf.ElapsedMs, rcptHkdf.ElapsedMicroseconds,
                rcptSharedSecret.LongLength, rcptKek.LongLength, rcptSalt.LongLength,
                documentId: version.DocumentId, documentVersionId: version.Id, userId: ownerUserId,
                notes: "Recipient share KEK derivation", cancellationToken: cancellationToken);
            await _perf.RecordAsync("Share End-to-End", "ML-KEM+HKDF+AES-Wrap", totalElapsed.TotalMilliseconds, (long)Math.Round(totalElapsed.TotalMicroseconds),
                dek.LongLength, rcptEncaps.Ciphertext.LongLength + rcptWrap.WrappedKey.LongLength,
                rcptEncaps.Ciphertext.LongLength + rcptSalt.LongLength + rcptWrap.WrappedKey.LongLength + rcptWrap.Nonce.LongLength + rcptWrap.AuthTag.LongLength,
                isEndToEnd: true, documentId: version.DocumentId, documentVersionId: version.Id, userId: ownerUserId,
                cancellationToken: cancellationToken);

            await _audit.LogAsync(AuditEventTypes.DocumentShared, AuditOutcome.Success,
                $"Shared '{version.Document.Title}' v{version.VersionNumber} with {recipient.Email} using recipient-specific {rcptEncaps.Algorithm} key record (ciphertext not duplicated).",
                userId: ownerUserId, userRole: ownerRole,
                documentId: version.DocumentId, documentVersionId: version.Id,
                ipAddress: ipAddress, durationMs: Math.Round(totalElapsed.TotalMilliseconds, 2),
                cancellationToken: cancellationToken);

            return new ShareDocumentResult(true, null, permission.Id);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to share document version {VersionId} with recipient {RecipientId}.", documentVersionId, recipientUserId);
            return new ShareDocumentResult(false, "Unable to complete secure sharing due to a cryptographic or storage error.");
        }
        finally
        {
            if (ownerPrivKey is not null) CryptographicOperations.ZeroMemory(ownerPrivKey);
            if (ownerSharedSecret is not null) CryptographicOperations.ZeroMemory(ownerSharedSecret);
            if (ownerKek is not null) CryptographicOperations.ZeroMemory(ownerKek);
            if (dek is not null) CryptographicOperations.ZeroMemory(dek);
            if (rcptSharedSecret is not null) CryptographicOperations.ZeroMemory(rcptSharedSecret);
            if (rcptKek is not null) CryptographicOperations.ZeroMemory(rcptKek);
        }
    }

    public async Task<ShareDocumentResult> RevokeShareAsync(
        Guid sharePermissionId,
        string requestingUserId,
        string? requestingUserRole,
        string? ipAddress,
        CancellationToken cancellationToken = default)
    {
        var share = await _db.SharePermissions
            .Include(s => s.Document)
            .Include(s => s.DocumentVersion)
            .Include(s => s.RecipientKeyRecord)
            .Include(s => s.RecipientUser)
            .FirstOrDefaultAsync(s => s.Id == sharePermissionId, cancellationToken);

        if (share is null)
            return new ShareDocumentResult(false, "Sharing permission record not found.");

        if (!string.Equals(share.Document.OwnerId, requestingUserId, StringComparison.Ordinal))
        {
            await _audit.LogAsync(AuditEventTypes.UnauthorizedAccessDenied, AuditOutcome.Denied,
                $"Revoke denied for share {sharePermissionId}: requester is not the document owner.",
                userId: requestingUserId, userRole: requestingUserRole, documentId: share.DocumentId,
                documentVersionId: share.DocumentVersionId, ipAddress: ipAddress, cancellationToken: cancellationToken);
            return new ShareDocumentResult(false, "Only the document owner can revoke sharing permissions.");
        }

        if (share.Status == ShareStatus.Revoked)
            return new ShareDocumentResult(false, "This sharing permission has already been revoked.");

        DateTime now = DateTime.UtcNow;
        share.Status = ShareStatus.Revoked;
        share.RevokedAtUtc = now;
        share.RevokedByUserId = requestingUserId;

        share.RecipientKeyRecord.IsActive = false;
        share.RecipientKeyRecord.RevokedAtUtc = now;

        await _db.SaveChangesAsync(cancellationToken);

        await _audit.LogAsync(AuditEventTypes.ShareRevoked, AuditOutcome.Success,
            $"Revoked access for {share.RecipientUser.Email} to '{share.Document.Title}' v{share.DocumentVersion.VersionNumber}. Future server-mediated retrieval is blocked.",
            userId: requestingUserId, userRole: requestingUserRole, documentId: share.DocumentId,
            documentVersionId: share.DocumentVersionId, ipAddress: ipAddress, cancellationToken: cancellationToken);

        return new ShareDocumentResult(true, null, share.Id);
    }
}
