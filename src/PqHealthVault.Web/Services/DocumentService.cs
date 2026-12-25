using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Cryptography;
using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;
using PqHealthVault.Web.Storage;

namespace PqHealthVault.Web.Services;

public sealed class DocumentService : IDocumentService
{
    private readonly ApplicationDbContext _db;
    private readonly IAesGcmService _aes;
    private readonly IMlKemService _mlKem;
    private readonly IMlDsaService _mlDsa;
    private readonly IHkdfService _hkdf;
    private readonly IKeyWrappingService _keyWrap;
    private readonly IKeyManagementService _keyMgmt;
    private readonly IFileStorageService _storage;
    private readonly IFileValidationService _validator;
    private readonly IAuditService _audit;
    private readonly IPerformanceService _perf;
    private readonly ILogger<DocumentService> _logger;

    public DocumentService(
        ApplicationDbContext db,
        IAesGcmService aes,
        IMlKemService mlKem,
        IMlDsaService mlDsa,
        IHkdfService hkdf,
        IKeyWrappingService keyWrap,
        IKeyManagementService keyMgmt,
        IFileStorageService storage,
        IFileValidationService validator,
        IAuditService audit,
        IPerformanceService perf,
        ILogger<DocumentService> logger)
    {
        _db = db;
        _aes = aes;
        _mlKem = mlKem;
        _mlDsa = mlDsa;
        _hkdf = hkdf;
        _keyWrap = keyWrap;
        _keyMgmt = keyMgmt;
        _storage = storage;
        _validator = validator;
        _audit = audit;
        _perf = perf;
        _logger = logger;
    }

    public async Task<DocumentOperationResult> UploadNewDocumentAsync(UploadDocumentRequest request, CancellationToken cancellationToken = default)
    {
        long totalStart = Stopwatch.GetTimestamp();

        // Enforce server-side upload role check
        if (request.UserRole is not (UserRoles.Doctor or UserRoles.LabStaff))
        {
            await _audit.LogAsync(AuditEventTypes.UnauthorizedAccessDenied, AuditOutcome.Denied,
                "Upload denied: role is not permitted to register medical documents.",
                userId: request.OwnerUserId, userRole: request.UserRole, ipAddress: request.IpAddress, cancellationToken: cancellationToken);
            return new DocumentOperationResult(false, "Only Doctor and Lab Staff accounts may upload new documents.");
        }

        FileValidationResult validation = _validator.Validate(request.OriginalFileName, request.FileBytes);
        if (!validation.IsValid)
        {
            await _audit.LogAsync(AuditEventTypes.ValidationRejected, AuditOutcome.Failed,
                $"Rejected uploaded file: {validation.ErrorMessage}",
                userId: request.OwnerUserId, userRole: request.UserRole, ipAddress: request.IpAddress, cancellationToken: cancellationToken);
            return new DocumentOperationResult(false, validation.ErrorMessage);
        }

        if (string.IsNullOrWhiteSpace(request.Title))
            return new DocumentOperationResult(false, "A document title is required.");

        var doc = new Document
        {
            Id = Guid.NewGuid(),
            OwnerId = request.OwnerUserId,
            Title = request.Title.Trim(),
            Description = string.IsNullOrWhiteSpace(request.Description) ? null : request.Description.Trim(),
            Category = string.IsNullOrWhiteSpace(request.Category) ? "Diagnostic Report" : request.Category.Trim(),
            CurrentVersionNumber = 1,
            CreatedAtUtc = DateTime.UtcNow,
            UpdatedAtUtc = DateTime.UtcNow
        };

        return await ProtectAndPersistVersionAsync(
            doc, isNewDocument: true, versionNumber: 1,
            uploaderUserId: request.OwnerUserId, uploaderRole: request.UserRole,
            validation, request.FileBytes, request.VersionNote, request.IpAddress,
            totalStart, cancellationToken);
    }

    public async Task<DocumentOperationResult> UploadNewVersionAsync(UploadVersionRequest request, CancellationToken cancellationToken = default)
    {
        long totalStart = Stopwatch.GetTimestamp();

        var doc = await _db.Documents
            .Include(d => d.Versions)
            .FirstOrDefaultAsync(d => d.Id == request.DocumentId, cancellationToken);

        if (doc is null)
            return new DocumentOperationResult(false, "Document was not found.");

        if (!string.Equals(doc.OwnerId, request.UploaderUserId, StringComparison.Ordinal))
        {
            await _audit.LogAsync(AuditEventTypes.UnauthorizedAccessDenied, AuditOutcome.Denied,
                "New version upload denied: requester is not the document owner.",
                userId: request.UploaderUserId, userRole: request.UserRole, documentId: doc.Id, ipAddress: request.IpAddress, cancellationToken: cancellationToken);
            return new DocumentOperationResult(false, "Only the document owner can upload a new version.");
        }

        FileValidationResult validation = _validator.Validate(request.OriginalFileName, request.FileBytes);
        if (!validation.IsValid)
        {
            await _audit.LogAsync(AuditEventTypes.ValidationRejected, AuditOutcome.Failed,
                $"Rejected new version file: {validation.ErrorMessage}",
                userId: request.UploaderUserId, userRole: request.UserRole, documentId: doc.Id, ipAddress: request.IpAddress, cancellationToken: cancellationToken);
            return new DocumentOperationResult(false, validation.ErrorMessage);
        }

        foreach (var existing in doc.Versions.Where(v => v.IsCurrent))
            existing.IsCurrent = false;

        int nextVersion = doc.CurrentVersionNumber + 1;
        doc.CurrentVersionNumber = nextVersion;
        doc.UpdatedAtUtc = DateTime.UtcNow;

        return await ProtectAndPersistVersionAsync(
            doc, isNewDocument: false, versionNumber: nextVersion,
            uploaderUserId: request.UploaderUserId, uploaderRole: request.UserRole,
            validation, request.FileBytes, request.VersionNote, request.IpAddress,
            totalStart, cancellationToken);
    }

    private async Task<DocumentOperationResult> ProtectAndPersistVersionAsync(
        Document doc,
        bool isNewDocument,
        int versionNumber,
        string uploaderUserId,
        string? uploaderRole,
        FileValidationResult validation,
        byte[] fileBytes,
        string? versionNote,
        string? ipAddress,
        long totalStart,
        CancellationToken cancellationToken)
    {
        await _keyMgmt.EnsureUserKeysAsync(uploaderUserId, cancellationToken);
        UserCryptoKey ownerKemKey = await _keyMgmt.GetActiveKeyAsync(uploaderUserId, CryptoKeyPurpose.KeyEncapsulation, cancellationToken)
            ?? throw new InvalidOperationException("Uploader ML-KEM key pair is missing.");
        UserCryptoKey ownerDsaKey = await _keyMgmt.GetActiveKeyAsync(uploaderUserId, CryptoKeyPurpose.DigitalSignature, cancellationToken)
            ?? throw new InvalidOperationException("Uploader ML-DSA key pair is missing.");

        Guid versionId = Guid.NewGuid();
        DateTime createdAtUtc = DateTime.UtcNow;
        byte[]? dek = null;
        byte[]? sharedSecret = null;
        byte[]? kek = null;
        byte[]? signerPrivKey = null;
        string? savedBlobKey = null;

        try
        {
            // Steps 3-5: Generate fresh 256-bit DEK + 96-bit nonce and encrypt payload using AES-256-GCM
            dek = _aes.GenerateDek();
            byte[] nonce = _aes.GenerateNonce();
            byte[] aad = CanonicalMetadataBuilder.BuildDocumentAad(new CanonicalAadInput(
                doc.Id, versionId, versionNumber, doc.OwnerId, validation.ContentType, validation.SafeExtension, fileBytes.LongLength));
            AesGcmEncryptionResult encResult = _aes.Encrypt(fileBytes, dek, nonce, aad);

            // Step 6: ML-KEM encapsulation using owner's public key
            MlKemEncapsulationResult kemResult = _mlKem.Encapsulate(ownerKemKey.PublicKeyBytes);
            sharedSecret = kemResult.SharedSecret;

            // Step 7: Derive KEK using HKDF-SHA256 with domain/context separation
            byte[] hkdfSalt = _hkdf.GenerateSalt();
            string hkdfInfoStr = CanonicalMetadataBuilder.BuildHkdfInfoString(doc.Id, versionId, doc.OwnerId, ownerKemKey.KeyId);
            byte[] hkdfInfoBytes = Encoding.UTF8.GetBytes(hkdfInfoStr);
            HkdfDeriveResult hkdfResult = _hkdf.DeriveKey(sharedSecret, hkdfSalt, hkdfInfoBytes);
            kek = hkdfResult.DerivedKey;

            // Step 8: Wrap DEK using authenticated AES-256-GCM with distinct nonce
            byte[] wrapAad = CanonicalMetadataBuilder.BuildWrapAad(doc.Id, versionId, doc.OwnerId, ownerKemKey.KeyId, isOwnerRecord: true);
            KeyWrapResult wrapResult = _keyWrap.WrapDek(dek, kek, wrapAad);

            // Step 9: Sign canonical protected metadata + ciphertext SHA-256 digest using uploader's ML-DSA private key
            byte[] aadHash = CanonicalMetadataBuilder.ComputeSha256(aad);
            byte[] ctHash = CanonicalMetadataBuilder.ComputeSha256(encResult.Ciphertext);
            byte[] signaturePayload = CanonicalMetadataBuilder.BuildSignaturePayload(new CanonicalSignatureInput(
                doc.Id, versionId, versionNumber, uploaderUserId, ownerDsaKey.KeyId,
                _mlKem.AlgorithmName, _mlDsa.AlgorithmName, CryptographicConstants.AeadAlgorithm, CryptographicConstants.KdfAlgorithm,
                encResult.Nonce, encResult.AuthTag, aadHash, ctHash, createdAtUtc.Ticks, fileBytes.LongLength, validation.ContentType));

            signerPrivKey = await _keyMgmt.RecoverPrivateKeyAsync(ownerDsaKey, cancellationToken);
            MlDsaSignResult signResult = _mlDsa.Sign(signerPrivKey, signaturePayload);

            // Step 10: Persist encrypted blob outside wwwroot (zero plaintext written)
            savedBlobKey = await _storage.SaveEncryptedBlobAsync(doc.Id, versionId, encResult.Ciphertext, cancellationToken);

            int metadataOverheadBytes = encResult.Nonce.Length + encResult.AuthTag.Length +
                                        kemResult.Ciphertext.Length + hkdfSalt.Length +
                                        wrapResult.WrappedKey.Length + wrapResult.Nonce.Length +
                                        wrapResult.AuthTag.Length + signResult.Signature.Length;

            var version = new DocumentVersion
            {
                Id = versionId,
                DocumentId = doc.Id,
                VersionNumber = versionNumber,
                UploadedByUserId = uploaderUserId,
                OriginalFileName = validation.SanitizedFileName,
                SafeFileExtension = validation.SafeExtension,
                ContentType = validation.ContentType,
                OriginalSizeBytes = fileBytes.LongLength,
                CiphertextSizeBytes = encResult.Ciphertext.LongLength,
                StorageBlobKey = savedBlobKey,
                StorageProvider = _storage.ProviderName,
                IsCurrent = true,
                VersionNote = string.IsNullOrWhiteSpace(versionNote) ? null : versionNote.Trim(),
                CreatedAtUtc = createdAtUtc
            };

            var cryptoMeta = new CryptoMetadata
            {
                DocumentVersionId = versionId,
                AeadAlgorithm = CryptographicConstants.AeadAlgorithm,
                KemAlgorithm = kemResult.Algorithm,
                DsaAlgorithm = signResult.Algorithm,
                KdfAlgorithm = hkdfResult.Algorithm,
                CanonicalVersion = CryptographicConstants.CanonicalSignatureVersion,
                AesNonce = encResult.Nonce,
                AesAuthTag = encResult.AuthTag,
                AadHashSha256 = aadHash,
                CiphertextHashSha256 = ctHash,
                SignerUserId = uploaderUserId,
                SignerKeyId = ownerDsaKey.KeyId,
                SignatureBytes = signResult.Signature,
                MetadataOverheadBytes = metadataOverheadBytes,
                CreatedAtUtcTicks = createdAtUtc.Ticks,
                CreatedAtUtc = createdAtUtc
            };

            var ownerKeyRecord = new RecipientKeyRecord
            {
                DocumentVersionId = versionId,
                RecipientUserId = doc.OwnerId,
                RecipientKemKeyId = ownerKemKey.KeyId,
                KemAlgorithm = kemResult.Algorithm,
                KemCiphertext = kemResult.Ciphertext,
                KdfAlgorithm = hkdfResult.Algorithm,
                HkdfSalt = hkdfSalt,
                HkdfInfoContext = hkdfInfoStr,
                KeyWrapAlgorithm = CryptographicConstants.KeyWrapAlgorithm,
                WrappedDek = wrapResult.WrappedKey,
                WrapNonce = wrapResult.Nonce,
                WrapAuthTag = wrapResult.AuthTag,
                IsOwnerRecord = true,
                IsActive = true,
                CreatedAtUtc = createdAtUtc
            };

            if (isNewDocument)
                _db.Documents.Add(doc);

            _db.DocumentVersions.Add(version);
            _db.CryptoMetadata.Add(cryptoMeta);
            _db.RecipientKeyRecords.Add(ownerKeyRecord);

            await _db.SaveChangesAsync(cancellationToken);

            TimeSpan totalElapsed = Stopwatch.GetElapsedTime(totalStart);

            // Step 11: Record individual + end-to-end performance metrics and audit log
            await _perf.RecordAsync("AES-256-GCM Encrypt", CryptographicConstants.AeadAlgorithm, encResult.ElapsedMs, encResult.ElapsedMicroseconds,
                fileBytes.LongLength, encResult.Ciphertext.LongLength, encResult.Nonce.Length + encResult.AuthTag.Length,
                documentId: doc.Id, documentVersionId: versionId, userId: uploaderUserId, cancellationToken: cancellationToken);
            await _perf.RecordAsync("ML-KEM Encapsulate", kemResult.Algorithm, kemResult.ElapsedMs, kemResult.ElapsedMicroseconds,
                ownerKemKey.PublicKeyBytes.LongLength, kemResult.Ciphertext.LongLength, kemResult.Ciphertext.LongLength,
                documentId: doc.Id, documentVersionId: versionId, userId: uploaderUserId, cancellationToken: cancellationToken);
            await _perf.RecordAsync("HKDF-SHA256 Derive", hkdfResult.Algorithm, hkdfResult.ElapsedMs, hkdfResult.ElapsedMicroseconds,
                sharedSecret.LongLength, kek.LongLength, hkdfSalt.LongLength,
                documentId: doc.Id, documentVersionId: versionId, userId: uploaderUserId, cancellationToken: cancellationToken);
            await _perf.RecordAsync("DEK Wrap (AES-GCM)", CryptographicConstants.KeyWrapAlgorithm, wrapResult.ElapsedMs, wrapResult.ElapsedMicroseconds,
                dek.LongLength, wrapResult.WrappedKey.LongLength, wrapResult.Nonce.Length + wrapResult.AuthTag.Length,
                documentId: doc.Id, documentVersionId: versionId, userId: uploaderUserId, cancellationToken: cancellationToken);
            await _perf.RecordAsync("ML-DSA Sign", signResult.Algorithm, signResult.ElapsedMs, signResult.ElapsedMicroseconds,
                signaturePayload.LongLength, signResult.Signature.LongLength, signResult.Signature.LongLength,
                documentId: doc.Id, documentVersionId: versionId, userId: uploaderUserId, cancellationToken: cancellationToken);
            await _perf.RecordAsync("Upload End-to-End", "Hybrid (AES+ML-KEM+ML-DSA)", totalElapsed.TotalMilliseconds, (long)Math.Round(totalElapsed.TotalMicroseconds),
                fileBytes.LongLength, encResult.Ciphertext.LongLength + metadataOverheadBytes, metadataOverheadBytes,
                isEndToEnd: true, documentId: doc.Id, documentVersionId: versionId, userId: uploaderUserId, cancellationToken: cancellationToken);

            await _audit.LogAsync(
                isNewDocument ? AuditEventTypes.DocumentUploaded : AuditEventTypes.DocumentVersionUploaded,
                AuditOutcome.Success,
                $"Encrypted and signed document '{doc.Title}' v{versionNumber} ({fileBytes.LongLength:N0} bytes; metadata overhead {metadataOverheadBytes:N0} bytes; {validation.SafeExtension}).",
                userId: uploaderUserId, userRole: uploaderRole,
                documentId: doc.Id, documentVersionId: versionId,
                ipAddress: ipAddress, durationMs: Math.Round(totalElapsed.TotalMilliseconds, 2),
                cancellationToken: cancellationToken);

            return new DocumentOperationResult(true, null, doc.Id, versionId, versionNumber);
        }
        catch (Exception ex)
        {
            if (savedBlobKey is not null)
            {
                try { await _storage.DeleteBlobAsync(savedBlobKey, cancellationToken); } catch { /* ignore cleanup error */ }
            }

            _logger.LogError(ex, "Encrypted upload failed for document {DocumentId}.", doc.Id);
            await _audit.LogAsync(AuditEventTypes.DocumentUploaded, AuditOutcome.Failed,
                "Encrypted upload failed during cryptographic protection or storage.",
                userId: uploaderUserId, userRole: uploaderRole, documentId: doc.Id, ipAddress: ipAddress, cancellationToken: cancellationToken);
            return new DocumentOperationResult(false, "An error occurred while encrypting and storing the document. No plaintext was persisted.");
        }
        finally
        {
            if (dek is not null) CryptographicOperations.ZeroMemory(dek);
            if (sharedSecret is not null) CryptographicOperations.ZeroMemory(sharedSecret);
            if (kek is not null) CryptographicOperations.ZeroMemory(kek);
            if (signerPrivKey is not null) CryptographicOperations.ZeroMemory(signerPrivKey);
        }
    }

    public async Task<bool> CanUserAccessVersionAsync(Guid documentVersionId, string userId, CancellationToken cancellationToken = default)
    {
        var version = await _db.DocumentVersions
            .AsNoTracking()
            .Include(v => v.Document)
            .FirstOrDefaultAsync(v => v.Id == documentVersionId, cancellationToken);

        if (version is null) return false;
        if (string.Equals(version.Document.OwnerId, userId, StringComparison.Ordinal)) return true;

        DateTime now = DateTime.UtcNow;
        bool hasActiveShare = await _db.SharePermissions
            .AsNoTracking()
            .Include(s => s.RecipientKeyRecord)
            .AnyAsync(s =>
                s.DocumentVersionId == documentVersionId &&
                s.RecipientUserId == userId &&
                s.Status == ShareStatus.Active &&
                (s.ExpiresAtUtc == null || s.ExpiresAtUtc > now) &&
                s.RecipientKeyRecord.IsActive,
                cancellationToken);

        return hasActiveShare;
    }

    public async Task<DownloadDocumentResult> DownloadDocumentVersionAsync(
        Guid documentVersionId,
        string requestingUserId,
        string? requestingUserEmail,
        string? requestingUserRole,
        string? ipAddress,
        CancellationToken cancellationToken = default)
    {
        long totalStart = Stopwatch.GetTimestamp();

        var version = await _db.DocumentVersions
            .Include(v => v.Document)
            .Include(v => v.CryptoMetadata)
            .Include(v => v.RecipientKeyRecords)
            .FirstOrDefaultAsync(v => v.Id == documentVersionId, cancellationToken);

        if (version?.CryptoMetadata is null)
        {
            return new DownloadDocumentResult(false, false, false, "Document version not found.");
        }

        // Step 2: Strict server-side ownership or active non-expired sharing permission check
        // Note: Administrators do NOT automatically get permission to decrypt other users' documents.
        bool isOwner = string.Equals(version.Document.OwnerId, requestingUserId, StringComparison.Ordinal);
        DateTime now = DateTime.UtcNow;
        RecipientKeyRecord? keyRecord;

        if (isOwner)
        {
            keyRecord = version.RecipientKeyRecords
                .FirstOrDefault(r => r.RecipientUserId == requestingUserId && r.IsOwnerRecord && r.IsActive);
        }
        else
        {
            var activeShare = await _db.SharePermissions
                .Include(s => s.RecipientKeyRecord)
                .FirstOrDefaultAsync(s =>
                    s.DocumentVersionId == documentVersionId &&
                    s.RecipientUserId == requestingUserId &&
                    s.Status == ShareStatus.Active &&
                    (s.ExpiresAtUtc == null || s.ExpiresAtUtc > now) &&
                    s.RecipientKeyRecord.IsActive,
                    cancellationToken);

            keyRecord = activeShare?.RecipientKeyRecord;
        }

        if (keyRecord is null)
        {
            await _audit.LogAsync(AuditEventTypes.UnauthorizedAccessDenied, AuditOutcome.Denied,
                $"Denied download of document {version.DocumentId} v{version.VersionNumber}: user lacks active ownership or sharing permission.",
                userId: requestingUserId, userEmail: requestingUserEmail, userRole: requestingUserRole,
                documentId: version.DocumentId, documentVersionId: version.Id, ipAddress: ipAddress,
                durationMs: Math.Round(Stopwatch.GetElapsedTime(totalStart).TotalMilliseconds, 2),
                cancellationToken: cancellationToken);
            return new DownloadDocumentResult(false, IsUnauthorized: true, IsIntegrityFailure: false,
                "Access denied. You do not have an active permission to download this document version.");
        }

        byte[]? recipientPrivKey = null;
        byte[]? sharedSecret = null;
        byte[]? kek = null;
        byte[]? dek = null;

        try
        {
            // Step 3: Retrieve ciphertext blob
            byte[] ciphertext = await _storage.ReadEncryptedBlobAsync(version.StorageBlobKey, cancellationToken);
            CryptoMetadata meta = version.CryptoMetadata;

            // Step 4: Verify ML-DSA signature BEFORE decapsulation or decryption
            UserCryptoKey? signerKey = await _keyMgmt.GetKeyByKeyIdAsync(meta.SignerKeyId, cancellationToken);
            if (signerKey is null)
            {
                await _audit.LogAsync(AuditEventTypes.SignatureVerificationFailed, AuditOutcome.Failed,
                    $"Signature verification failed: signer public key '{meta.SignerKeyId}' not found.",
                    userId: requestingUserId, userEmail: requestingUserEmail, userRole: requestingUserRole,
                    documentId: version.DocumentId, documentVersionId: version.Id, ipAddress: ipAddress, cancellationToken: cancellationToken);
                return new DownloadDocumentResult(false, false, true, "Digital signature verification failed: signer key unavailable.");
            }

            byte[] aad = CanonicalMetadataBuilder.BuildDocumentAad(new CanonicalAadInput(
                version.DocumentId, version.Id, version.VersionNumber, version.Document.OwnerId,
                version.ContentType, version.SafeFileExtension, version.OriginalSizeBytes));
            byte[] aadHash = CanonicalMetadataBuilder.ComputeSha256(aad);
            byte[] ctHash = CanonicalMetadataBuilder.ComputeSha256(ciphertext);
            byte[] sigPayload = CanonicalMetadataBuilder.BuildSignaturePayload(new CanonicalSignatureInput(
                version.DocumentId, version.Id, version.VersionNumber, meta.SignerUserId, meta.SignerKeyId,
                meta.KemAlgorithm, meta.DsaAlgorithm, meta.AeadAlgorithm, meta.KdfAlgorithm,
                meta.AesNonce, meta.AesAuthTag, aadHash, ctHash, meta.CreatedAtUtcTicks,
                version.OriginalSizeBytes, version.ContentType));

            MlDsaVerifyResult verifyResult = _mlDsa.Verify(signerKey.PublicKeyBytes, sigPayload, meta.SignatureBytes);

            await _perf.RecordAsync("ML-DSA Verify", verifyResult.Algorithm, verifyResult.ElapsedMs, verifyResult.ElapsedMicroseconds,
                sigPayload.LongLength + meta.SignatureBytes.LongLength, 0, 0,
                outcome: verifyResult.IsValid ? "Success" : "Failed",
                documentId: version.DocumentId, documentVersionId: version.Id, userId: requestingUserId, cancellationToken: cancellationToken);

            if (!verifyResult.IsValid)
            {
                await _audit.LogAsync(AuditEventTypes.SignatureVerificationFailed, AuditOutcome.Failed,
                    $"Rejected download of '{version.Document.Title}' v{version.VersionNumber}: ML-DSA signature verification failed (possible tampering).",
                    userId: requestingUserId, userEmail: requestingUserEmail, userRole: requestingUserRole,
                    documentId: version.DocumentId, documentVersionId: version.Id, ipAddress: ipAddress, cancellationToken: cancellationToken);
                return new DownloadDocumentResult(false, false, true,
                    "Integrity check failed: ML-DSA digital signature is invalid. The document or its metadata may have been modified.");
            }

            // Step 5: ML-KEM decapsulation using authorized recipient's protected private key
            UserCryptoKey? recipientKemKey = await _keyMgmt.GetKeyByKeyIdAsync(keyRecord.RecipientKemKeyId, cancellationToken);
            if (recipientKemKey is null || !string.Equals(recipientKemKey.UserId, requestingUserId, StringComparison.Ordinal))
            {
                return new DownloadDocumentResult(false, false, true, "Recipient ML-KEM key record could not be verified.");
            }

            recipientPrivKey = await _keyMgmt.RecoverPrivateKeyAsync(recipientKemKey, cancellationToken);
            MlKemDecapsulationResult decapsResult = _mlKem.Decapsulate(recipientPrivKey, keyRecord.KemCiphertext);
            sharedSecret = decapsResult.SharedSecret;

            // Step 6: Derive KEK using HKDF-SHA256
            byte[] hkdfInfoBytes = Encoding.UTF8.GetBytes(keyRecord.HkdfInfoContext);
            HkdfDeriveResult hkdfResult = _hkdf.DeriveKey(sharedSecret, keyRecord.HkdfSalt, hkdfInfoBytes);
            kek = hkdfResult.DerivedKey;

            // Step 7: Recover DEK via authenticated AES-256-GCM unwrap
            byte[] wrapAad = CanonicalMetadataBuilder.BuildWrapAad(
                version.DocumentId, version.Id, keyRecord.RecipientUserId, keyRecord.RecipientKemKeyId, keyRecord.IsOwnerRecord);
            AesGcmDecryptionResult unwrapResult = _keyWrap.UnwrapDek(
                keyRecord.WrappedDek, kek, keyRecord.WrapNonce, keyRecord.WrapAuthTag, wrapAad);
            dek = unwrapResult.Plaintext;

            // Step 8: Decrypt and authenticate ciphertext using AES-256-GCM
            AesGcmDecryptionResult decResult = _aes.Decrypt(ciphertext, dek, meta.AesNonce, meta.AesAuthTag, aad);

            TimeSpan totalElapsed = Stopwatch.GetElapsedTime(totalStart);

            // Step 10: Record metrics & audit log
            await _perf.RecordAsync("ML-KEM Decapsulate", decapsResult.Algorithm, decapsResult.ElapsedMs, decapsResult.ElapsedMicroseconds,
                keyRecord.KemCiphertext.LongLength, sharedSecret.LongLength, 0,
                documentId: version.DocumentId, documentVersionId: version.Id, userId: requestingUserId, cancellationToken: cancellationToken);
            await _perf.RecordAsync("HKDF-SHA256 Derive", hkdfResult.Algorithm, hkdfResult.ElapsedMs, hkdfResult.ElapsedMicroseconds,
                sharedSecret.LongLength, kek.LongLength, keyRecord.HkdfSalt.LongLength,
                documentId: version.DocumentId, documentVersionId: version.Id, userId: requestingUserId, cancellationToken: cancellationToken);
            await _perf.RecordAsync("DEK Unwrap (AES-GCM)", CryptographicConstants.KeyWrapAlgorithm, unwrapResult.ElapsedMs, unwrapResult.ElapsedMicroseconds,
                keyRecord.WrappedDek.LongLength, dek.LongLength, 0,
                documentId: version.DocumentId, documentVersionId: version.Id, userId: requestingUserId, cancellationToken: cancellationToken);
            await _perf.RecordAsync("AES-256-GCM Decrypt", CryptographicConstants.AeadAlgorithm, decResult.ElapsedMs, decResult.ElapsedMicroseconds,
                ciphertext.LongLength, decResult.Plaintext.LongLength, 0,
                documentId: version.DocumentId, documentVersionId: version.Id, userId: requestingUserId, cancellationToken: cancellationToken);
            await _perf.RecordAsync("Download End-to-End", "Hybrid (Verify+ML-KEM+AES)", totalElapsed.TotalMilliseconds, (long)Math.Round(totalElapsed.TotalMicroseconds),
                ciphertext.LongLength, decResult.Plaintext.LongLength, meta.MetadataOverheadBytes,
                isEndToEnd: true, documentId: version.DocumentId, documentVersionId: version.Id, userId: requestingUserId, cancellationToken: cancellationToken);

            await _audit.LogAsync(AuditEventTypes.DocumentDownloaded, AuditOutcome.Success,
                $"Verified ML-DSA signature and decrypted '{version.Document.Title}' v{version.VersionNumber} ({decResult.Plaintext.LongLength:N0} bytes).",
                userId: requestingUserId, userEmail: requestingUserEmail, userRole: requestingUserRole,
                documentId: version.DocumentId, documentVersionId: version.Id, ipAddress: ipAddress,
                durationMs: Math.Round(totalElapsed.TotalMilliseconds, 2), cancellationToken: cancellationToken);

            return new DownloadDocumentResult(
                Success: true,
                IsUnauthorized: false,
                IsIntegrityFailure: false,
                ErrorMessage: null,
                Plaintext: decResult.Plaintext,
                FileName: version.OriginalFileName,
                ContentType: version.ContentType,
                VersionNumber: version.VersionNumber,
                SignatureVerified: true);
        }
        catch (AuthenticationTagMismatchException)
        {
            await _audit.LogAsync(AuditEventTypes.DecryptionFailed, AuditOutcome.Failed,
                $"AES-256-GCM authentication tag mismatch for '{version.Document.Title}' v{version.VersionNumber}.",
                userId: requestingUserId, userEmail: requestingUserEmail, userRole: requestingUserRole,
                documentId: version.DocumentId, documentVersionId: version.Id, ipAddress: ipAddress, cancellationToken: cancellationToken);
            return new DownloadDocumentResult(false, false, true,
                "Authenticated decryption failed: AES-GCM authentication tag mismatch.");
        }
        catch (CryptographicException ex)
        {
            _logger.LogWarning(ex, "Cryptographic failure during download of version {VersionId}.", documentVersionId);
            await _audit.LogAsync(AuditEventTypes.DecryptionFailed, AuditOutcome.Failed,
                $"Cryptographic error while recovering '{version.Document.Title}' v{version.VersionNumber}.",
                userId: requestingUserId, userEmail: requestingUserEmail, userRole: requestingUserRole,
                documentId: version.DocumentId, documentVersionId: version.Id, ipAddress: ipAddress, cancellationToken: cancellationToken);
            return new DownloadDocumentResult(false, false, true,
                "Cryptographic verification or decryption failed. File release was blocked.");
        }
        finally
        {
            if (recipientPrivKey is not null) CryptographicOperations.ZeroMemory(recipientPrivKey);
            if (sharedSecret is not null) CryptographicOperations.ZeroMemory(sharedSecret);
            if (kek is not null) CryptographicOperations.ZeroMemory(kek);
            if (dek is not null) CryptographicOperations.ZeroMemory(dek);
        }
    }

    public async Task<SignatureCheckResult> VerifyVersionSignatureAsync(
        Guid documentVersionId,
        string requestingUserId,
        string? requestingUserEmail,
        string? requestingUserRole,
        string? ipAddress,
        CancellationToken cancellationToken = default)
    {
        bool canAccess = await CanUserAccessVersionAsync(documentVersionId, requestingUserId, cancellationToken);
        if (!canAccess)
        {
            var metaRef = await _db.DocumentVersions
                .AsNoTracking()
                .Where(v => v.Id == documentVersionId)
                .Select(v => new { v.DocumentId, v.VersionNumber })
                .FirstOrDefaultAsync(cancellationToken);

            await _audit.LogAsync(AuditEventTypes.UnauthorizedAccessDenied, AuditOutcome.Denied,
                metaRef is not null
                    ? $"Denied ML-DSA signature verification for document {metaRef.DocumentId} v{metaRef.VersionNumber}: requester lacks active access."
                    : $"Denied ML-DSA signature verification for version {documentVersionId}: requester lacks active access.",
                userId: requestingUserId, userEmail: requestingUserEmail, userRole: requestingUserRole,
                documentId: metaRef?.DocumentId, documentVersionId: documentVersionId, ipAddress: ipAddress, cancellationToken: cancellationToken);
            return new SignatureCheckResult(false, false, "Access denied.", CryptographicConstants.DsaAlgorithm, string.Empty, 0);
        }

        var version = await _db.DocumentVersions
            .AsNoTracking()
            .Include(v => v.Document)
            .Include(v => v.CryptoMetadata)
            .FirstOrDefaultAsync(v => v.Id == documentVersionId, cancellationToken);

        if (version?.CryptoMetadata is null)
            return new SignatureCheckResult(false, false, "Document version not found.", CryptographicConstants.DsaAlgorithm, string.Empty, 0);

        CryptoMetadata meta = version.CryptoMetadata;
        UserCryptoKey? signerKey = await _keyMgmt.GetKeyByKeyIdAsync(meta.SignerKeyId, cancellationToken);
        if (signerKey is null)
        {
            await _audit.LogAsync(AuditEventTypes.SignatureVerificationFailed, AuditOutcome.Failed,
                $"Verification unavailable for '{version.Document.Title}' v{version.VersionNumber}: signer public key '{meta.SignerKeyId}' not found.",
                userId: requestingUserId, userEmail: requestingUserEmail, userRole: requestingUserRole,
                documentId: version.DocumentId, documentVersionId: version.Id, ipAddress: ipAddress, cancellationToken: cancellationToken);
            return new SignatureCheckResult(false, false, "Verification unavailable: signer public key could not be found.", meta.DsaAlgorithm, meta.SignerKeyId, 0);
        }

        byte[] ciphertext;
        try
        {
            ciphertext = await _storage.ReadEncryptedBlobAsync(version.StorageBlobKey, cancellationToken);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _logger.LogWarning(ex, "Operational error reading encrypted blob for verification of version {VersionId}.", documentVersionId);
            await _audit.LogAsync(AuditEventTypes.SignatureVerificationFailed, AuditOutcome.Failed,
                $"Verification unavailable for '{version.Document.Title}' v{version.VersionNumber}: encrypted artifact could not be read.",
                userId: requestingUserId, userEmail: requestingUserEmail, userRole: requestingUserRole,
                documentId: version.DocumentId, documentVersionId: version.Id, ipAddress: ipAddress, cancellationToken: cancellationToken);
            return new SignatureCheckResult(false, false, "Verification unavailable: encrypted artifact could not be read from storage.", meta.DsaAlgorithm, meta.SignerKeyId, 0);
        }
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

        MlDsaVerifyResult result = _mlDsa.Verify(signerKey.PublicKeyBytes, sigPayload, meta.SignatureBytes);

        await _perf.RecordAsync("ML-DSA Verify", result.Algorithm, result.ElapsedMs, result.ElapsedMicroseconds,
            sigPayload.LongLength + meta.SignatureBytes.LongLength, 0, 0,
            outcome: result.IsValid ? "Success" : "Failed",
            documentId: version.DocumentId, documentVersionId: version.Id, userId: requestingUserId, cancellationToken: cancellationToken);

        await _audit.LogAsync(
            result.IsValid ? AuditEventTypes.SignatureVerified : AuditEventTypes.SignatureVerificationFailed,
            result.IsValid ? AuditOutcome.Success : AuditOutcome.Failed,
            $"On-demand ML-DSA signature verification for '{version.Document.Title}' v{version.VersionNumber}: {(result.IsValid ? "VALID" : "INVALID")}.",
            userId: requestingUserId, userEmail: requestingUserEmail, userRole: requestingUserRole,
            documentId: version.DocumentId, documentVersionId: version.Id, ipAddress: ipAddress,
            durationMs: Math.Round(result.ElapsedMs, 3), cancellationToken: cancellationToken);

        return new SignatureCheckResult(
            true, result.IsValid,
            result.IsValid
                ? "ML-DSA-65 signature is VALID. Ciphertext and canonical protected metadata match the original signer's key."
                : "ML-DSA-65 signature is INVALID. Ciphertext or protected metadata has been modified.",
            meta.DsaAlgorithm, meta.SignerKeyId, Math.Round(result.ElapsedMs, 4));
    }
}
