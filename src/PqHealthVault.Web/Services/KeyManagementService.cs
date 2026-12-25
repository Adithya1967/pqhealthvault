using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Cryptography;
using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;

namespace PqHealthVault.Web.Services;

public sealed class KeyManagementService : IKeyManagementService
{
    private readonly ApplicationDbContext _db;
    private readonly IMlKemService _mlKem;
    private readonly IMlDsaService _mlDsa;
    private readonly IPrivateKeyProtector _protector;
    private readonly IPerformanceService _perf;
    private readonly IAuditService _audit;

    public KeyManagementService(
        ApplicationDbContext db,
        IMlKemService mlKem,
        IMlDsaService mlDsa,
        IPrivateKeyProtector protector,
        IPerformanceService perf,
        IAuditService audit)
    {
        _db = db;
        _mlKem = mlKem;
        _mlDsa = mlDsa;
        _protector = protector;
        _perf = perf;
        _audit = audit;
    }

    public async Task EnsureUserKeysAsync(string userId, CancellationToken cancellationToken = default)
    {
        bool hasKem = await _db.UserCryptoKeys.AnyAsync(
            k => k.UserId == userId && k.Purpose == CryptoKeyPurpose.KeyEncapsulation && k.IsActive,
            cancellationToken);

        if (!hasKem)
        {
            PqcKeyPairResult kemPair = _mlKem.GenerateKeyPair();
            string kemKeyId = $"KEM-{Guid.NewGuid():N}"[..20];
            ProtectedPrivateKeyBlob protectedKem = _protector.Protect(
                kemPair.PrivateKey, userId, kemKeyId, kemPair.Algorithm, CryptoKeyPurpose.KeyEncapsulation.ToString());
            CryptographicOperations.ZeroMemory(kemPair.PrivateKey);

            _db.UserCryptoKeys.Add(new UserCryptoKey
            {
                KeyId = kemKeyId,
                UserId = userId,
                Purpose = CryptoKeyPurpose.KeyEncapsulation,
                Algorithm = kemPair.Algorithm,
                PublicKeyBytes = kemPair.PublicKey,
                PublicKeyFingerprint = CanonicalMetadataBuilder.ComputeShortFingerprint(kemPair.PublicKey),
                ProtectedPrivateKeyBytes = protectedKem.Ciphertext,
                PrivateKeyNonce = protectedKem.Nonce,
                PrivateKeyAuthTag = protectedKem.AuthTag,
                ProtectionAlgorithm = protectedKem.ProtectionAlgorithm,
                IsActive = true,
                CreatedAtUtc = DateTime.UtcNow
            });

            await _db.SaveChangesAsync(cancellationToken);

            await _perf.RecordAsync("ML-KEM KeyGen", kemPair.Algorithm, kemPair.ElapsedMs, kemPair.ElapsedMicroseconds,
                0, kemPair.PublicKey.Length, 0, isEndToEnd: false, userId: userId,
                notes: $"Key provisioning ({kemKeyId})", cancellationToken: cancellationToken);

            await _audit.LogAsync(AuditEventTypes.KeyPairGenerated, AuditOutcome.Success,
                $"Generated protected {kemPair.Algorithm} key pair ({kemKeyId}).",
                userId: userId, cancellationToken: cancellationToken);
        }

        bool hasDsa = await _db.UserCryptoKeys.AnyAsync(
            k => k.UserId == userId && k.Purpose == CryptoKeyPurpose.DigitalSignature && k.IsActive,
            cancellationToken);

        if (!hasDsa)
        {
            PqcKeyPairResult dsaPair = _mlDsa.GenerateKeyPair();
            string dsaKeyId = $"DSA-{Guid.NewGuid():N}"[..20];
            ProtectedPrivateKeyBlob protectedDsa = _protector.Protect(
                dsaPair.PrivateKey, userId, dsaKeyId, dsaPair.Algorithm, CryptoKeyPurpose.DigitalSignature.ToString());
            CryptographicOperations.ZeroMemory(dsaPair.PrivateKey);

            _db.UserCryptoKeys.Add(new UserCryptoKey
            {
                KeyId = dsaKeyId,
                UserId = userId,
                Purpose = CryptoKeyPurpose.DigitalSignature,
                Algorithm = dsaPair.Algorithm,
                PublicKeyBytes = dsaPair.PublicKey,
                PublicKeyFingerprint = CanonicalMetadataBuilder.ComputeShortFingerprint(dsaPair.PublicKey),
                ProtectedPrivateKeyBytes = protectedDsa.Ciphertext,
                PrivateKeyNonce = protectedDsa.Nonce,
                PrivateKeyAuthTag = protectedDsa.AuthTag,
                ProtectionAlgorithm = protectedDsa.ProtectionAlgorithm,
                IsActive = true,
                CreatedAtUtc = DateTime.UtcNow
            });

            await _db.SaveChangesAsync(cancellationToken);

            await _perf.RecordAsync("ML-DSA KeyGen", dsaPair.Algorithm, dsaPair.ElapsedMs, dsaPair.ElapsedMicroseconds,
                0, dsaPair.PublicKey.Length, 0, isEndToEnd: false, userId: userId,
                notes: $"Key provisioning ({dsaKeyId})", cancellationToken: cancellationToken);

            await _audit.LogAsync(AuditEventTypes.KeyPairGenerated, AuditOutcome.Success,
                $"Generated protected {dsaPair.Algorithm} key pair ({dsaKeyId}).",
                userId: userId, cancellationToken: cancellationToken);
        }
    }

    public Task<UserCryptoKey?> GetActiveKeyAsync(string userId, CryptoKeyPurpose purpose, CancellationToken cancellationToken = default)
    {
        return _db.UserCryptoKeys
            .Where(k => k.UserId == userId && k.Purpose == purpose && k.IsActive)
            .OrderByDescending(k => k.CreatedAtUtc)
            .FirstOrDefaultAsync(cancellationToken);
    }

    public Task<UserCryptoKey?> GetKeyByKeyIdAsync(string keyId, CancellationToken cancellationToken = default)
    {
        return _db.UserCryptoKeys.FirstOrDefaultAsync(k => k.KeyId == keyId, cancellationToken);
    }

    public Task<byte[]> RecoverPrivateKeyAsync(UserCryptoKey key, CancellationToken cancellationToken = default)
    {
        var blob = new ProtectedPrivateKeyBlob(
            key.ProtectedPrivateKeyBytes,
            key.PrivateKeyNonce,
            key.PrivateKeyAuthTag,
            key.ProtectionAlgorithm);

        byte[] privateKey = _protector.Unprotect(blob, key.UserId, key.KeyId, key.Algorithm, key.Purpose.ToString());
        return Task.FromResult(privateKey);
    }

    public async Task<IReadOnlyList<UserCryptoKey>> GetUserKeysPublicInfoAsync(string userId, CancellationToken cancellationToken = default)
    {
        return await _db.UserCryptoKeys
            .AsNoTracking()
            .Where(k => k.UserId == userId)
            .OrderByDescending(k => k.IsActive)
            .ThenBy(k => k.Purpose)
            .ToListAsync(cancellationToken);
    }
}
