using System.Security.Cryptography;

namespace PqHealthVault.Web.Cryptography;

/// <summary>
/// Cross-platform persistent private-key protector using AES-256-GCM with a 256-bit master KEK.
/// Master KEK resolution order:
///   1. Security:MasterKeyBase64 configuration / environment variable (recommended for Docker/cloud).
///   2. Persistent local keystore file outside wwwroot (Security:KeyStorePath/master.key),
///      auto-generated on first launch so protected keys remain usable across restarts.
/// In production hospital deployments, replace this IPrivateKeyProtector implementation
/// with an HSM / cloud KMS adapter (e.g., Azure Key Vault, AWS KMS, HashiCorp Vault).
/// </summary>
public sealed class LocalMasterKeyPrivateKeyProtector : IPrivateKeyProtector, IDisposable
{
    private readonly byte[] _masterKey;
    private bool _disposed;

    public string ProtectionAlgorithm => CryptographicConstants.PrivateKeyProtectionAlgorithm;

    public LocalMasterKeyPrivateKeyProtector(IConfiguration configuration, IHostEnvironment environment, ILogger<LocalMasterKeyPrivateKeyProtector> logger)
    {
        string? envKey = configuration["Security:MasterKeyBase64"];
        if (!string.IsNullOrWhiteSpace(envKey))
        {
            byte[] decoded = Convert.FromBase64String(envKey.Trim());
            if (decoded.Length != CryptographicConstants.MasterKeySizeBytes)
                throw new InvalidOperationException($"Security:MasterKeyBase64 must decode to exactly {CryptographicConstants.MasterKeySizeBytes} bytes.");
            _masterKey = decoded;
            logger.LogInformation("Private-key protector initialized using configured MasterKeyBase64.");
            return;
        }

        string configuredDir = configuration["Security:KeyStorePath"] ?? "App_Data/keystore";
        string keyStoreDir = Path.IsPathRooted(configuredDir)
            ? configuredDir
            : Path.Combine(environment.ContentRootPath, configuredDir);

        Directory.CreateDirectory(keyStoreDir);
        string masterKeyFile = Path.Combine(keyStoreDir, "master.key");

        if (File.Exists(masterKeyFile))
        {
            byte[] existing = Convert.FromBase64String(File.ReadAllText(masterKeyFile).Trim());
            if (existing.Length != CryptographicConstants.MasterKeySizeBytes)
                throw new InvalidOperationException("Persisted master key file has invalid length.");
            _masterKey = existing;
            logger.LogInformation("Private-key protector loaded persistent master key from keystore directory.");
        }
        else
        {
            byte[] generated = RandomNumberGenerator.GetBytes(CryptographicConstants.MasterKeySizeBytes);
            string tempFile = masterKeyFile + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllText(tempFile, Convert.ToBase64String(generated));

            if (!OperatingSystem.IsWindows())
            {
                try
                {
                    File.SetUnixFileMode(tempFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                }
                catch
                {
                    // Best-effort permission tightening on non-POSIX filesystems
                }
            }

            File.Move(tempFile, masterKeyFile, overwrite: false);
            _masterKey = generated;
            logger.LogWarning("Generated a new local master key file in keystore directory for academic prototype use. Set Security__MasterKeyBase64 in production.");
        }
    }

    public ProtectedPrivateKeyBlob Protect(byte[] privateKeyBytes, string userId, string keyId, string algorithm, string keyPurpose)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(privateKeyBytes);

        byte[] nonce = RandomNumberGenerator.GetBytes(CryptographicConstants.GcmNonceSizeBytes);
        byte[] ciphertext = new byte[privateKeyBytes.Length];
        byte[] tag = new byte[CryptographicConstants.GcmTagSizeBytes];
        byte[] aad = CanonicalMetadataBuilder.BuildPrivateKeyAad(userId, keyId, algorithm, keyPurpose);

        using var aesGcm = new AesGcm(_masterKey, CryptographicConstants.GcmTagSizeBytes);
        aesGcm.Encrypt(nonce, privateKeyBytes, ciphertext, tag, aad);

        return new ProtectedPrivateKeyBlob(ciphertext, nonce, tag, ProtectionAlgorithm);
    }

    public byte[] Unprotect(ProtectedPrivateKeyBlob protectedBlob, string userId, string keyId, string algorithm, string keyPurpose)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(protectedBlob);

        byte[] plaintext = new byte[protectedBlob.Ciphertext.Length];
        byte[] aad = CanonicalMetadataBuilder.BuildPrivateKeyAad(userId, keyId, algorithm, keyPurpose);

        using var aesGcm = new AesGcm(_masterKey, CryptographicConstants.GcmTagSizeBytes);
        aesGcm.Decrypt(protectedBlob.Nonce, protectedBlob.Ciphertext, protectedBlob.AuthTag, plaintext, aad);

        return plaintext;
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            CryptographicOperations.ZeroMemory(_masterKey);
            _disposed = true;
        }
    }
}
