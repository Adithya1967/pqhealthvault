using System.Diagnostics;
using System.Security.Cryptography;

namespace PqHealthVault.Web.Cryptography;

public sealed class AesGcmService : IAesGcmService
{
    public byte[] GenerateDek()
    {
        return RandomNumberGenerator.GetBytes(CryptographicConstants.DekSizeBytes);
    }

    public byte[] GenerateNonce()
    {
        return RandomNumberGenerator.GetBytes(CryptographicConstants.GcmNonceSizeBytes);
    }

    public AesGcmEncryptionResult Encrypt(
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> associatedData)
    {
        if (key.Length != CryptographicConstants.DekSizeBytes)
            throw new ArgumentException($"AES-256-GCM requires a {CryptographicConstants.DekSizeBytes}-byte key.", nameof(key));
        if (nonce.Length != CryptographicConstants.GcmNonceSizeBytes)
            throw new ArgumentException($"AES-256-GCM requires a {CryptographicConstants.GcmNonceSizeBytes}-byte nonce.", nameof(nonce));

        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[CryptographicConstants.GcmTagSizeBytes];

        long start = Stopwatch.GetTimestamp();
        using var aesGcm = new AesGcm(key, CryptographicConstants.GcmTagSizeBytes);
        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        TimeSpan elapsed = Stopwatch.GetElapsedTime(start);

        return new AesGcmEncryptionResult(
            ciphertext,
            nonce.ToArray(),
            tag,
            elapsed.TotalMilliseconds,
            (long)Math.Round(elapsed.TotalMicroseconds));
    }

    public AesGcmDecryptionResult Decrypt(
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> authTag,
        ReadOnlySpan<byte> associatedData)
    {
        if (key.Length != CryptographicConstants.DekSizeBytes)
            throw new ArgumentException($"AES-256-GCM requires a {CryptographicConstants.DekSizeBytes}-byte key.", nameof(key));
        if (nonce.Length != CryptographicConstants.GcmNonceSizeBytes)
            throw new ArgumentException($"AES-256-GCM requires a {CryptographicConstants.GcmNonceSizeBytes}-byte nonce.", nameof(nonce));
        if (authTag.Length != CryptographicConstants.GcmTagSizeBytes)
            throw new ArgumentException($"AES-256-GCM requires a {CryptographicConstants.GcmTagSizeBytes}-byte authentication tag.", nameof(authTag));

        byte[] plaintext = new byte[ciphertext.Length];

        long start = Stopwatch.GetTimestamp();
        using var aesGcm = new AesGcm(key, CryptographicConstants.GcmTagSizeBytes);
        aesGcm.Decrypt(nonce, ciphertext, authTag, plaintext, associatedData);
        TimeSpan elapsed = Stopwatch.GetElapsedTime(start);

        return new AesGcmDecryptionResult(
            plaintext,
            elapsed.TotalMilliseconds,
            (long)Math.Round(elapsed.TotalMicroseconds));
    }
}
