using System.Diagnostics;
using System.Security.Cryptography;

namespace PqHealthVault.Web.Cryptography;

public sealed class KeyWrappingService : IKeyWrappingService
{
    public KeyWrapResult WrapDek(byte[] dek, byte[] kek, byte[] associatedData)
    {
        ArgumentNullException.ThrowIfNull(dek);
        ArgumentNullException.ThrowIfNull(kek);
        ArgumentNullException.ThrowIfNull(associatedData);

        if (dek.Length != CryptographicConstants.DekSizeBytes)
            throw new ArgumentException($"DEK must be {CryptographicConstants.DekSizeBytes} bytes.", nameof(dek));
        if (kek.Length != CryptographicConstants.KekSizeBytes)
            throw new ArgumentException($"KEK must be {CryptographicConstants.KekSizeBytes} bytes.", nameof(kek));

        byte[] nonce = RandomNumberGenerator.GetBytes(CryptographicConstants.GcmNonceSizeBytes);
        byte[] wrapped = new byte[dek.Length];
        byte[] tag = new byte[CryptographicConstants.GcmTagSizeBytes];

        long start = Stopwatch.GetTimestamp();
        using var aesGcm = new AesGcm(kek, CryptographicConstants.GcmTagSizeBytes);
        aesGcm.Encrypt(nonce, dek, wrapped, tag, associatedData);
        TimeSpan elapsed = Stopwatch.GetElapsedTime(start);

        return new KeyWrapResult(
            wrapped,
            nonce,
            tag,
            elapsed.TotalMilliseconds,
            (long)Math.Round(elapsed.TotalMicroseconds));
    }

    public AesGcmDecryptionResult UnwrapDek(byte[] wrappedDek, byte[] kek, byte[] nonce, byte[] authTag, byte[] associatedData)
    {
        ArgumentNullException.ThrowIfNull(wrappedDek);
        ArgumentNullException.ThrowIfNull(kek);
        ArgumentNullException.ThrowIfNull(nonce);
        ArgumentNullException.ThrowIfNull(authTag);
        ArgumentNullException.ThrowIfNull(associatedData);

        if (kek.Length != CryptographicConstants.KekSizeBytes)
            throw new ArgumentException($"KEK must be {CryptographicConstants.KekSizeBytes} bytes.", nameof(kek));
        if (nonce.Length != CryptographicConstants.GcmNonceSizeBytes)
            throw new ArgumentException($"Wrap nonce must be {CryptographicConstants.GcmNonceSizeBytes} bytes.", nameof(nonce));
        if (authTag.Length != CryptographicConstants.GcmTagSizeBytes)
            throw new ArgumentException($"Wrap auth tag must be {CryptographicConstants.GcmTagSizeBytes} bytes.", nameof(authTag));

        byte[] dek = new byte[wrappedDek.Length];

        long start = Stopwatch.GetTimestamp();
        using var aesGcm = new AesGcm(kek, CryptographicConstants.GcmTagSizeBytes);
        aesGcm.Decrypt(nonce, wrappedDek, authTag, dek, associatedData);
        TimeSpan elapsed = Stopwatch.GetElapsedTime(start);

        return new AesGcmDecryptionResult(
            dek,
            elapsed.TotalMilliseconds,
            (long)Math.Round(elapsed.TotalMicroseconds));
    }
}
