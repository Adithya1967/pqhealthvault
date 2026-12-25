using System.Diagnostics;
using System.Security.Cryptography;

namespace PqHealthVault.Web.Cryptography;

public sealed class HkdfService : IHkdfService
{
    public byte[] GenerateSalt()
    {
        return RandomNumberGenerator.GetBytes(CryptographicConstants.HkdfSaltSizeBytes);
    }

    public HkdfDeriveResult DeriveKey(
        byte[] inputKeyMaterial,
        byte[] salt,
        byte[] info,
        int outputLengthBytes = CryptographicConstants.KekSizeBytes)
    {
        ArgumentNullException.ThrowIfNull(inputKeyMaterial);
        ArgumentNullException.ThrowIfNull(salt);
        ArgumentNullException.ThrowIfNull(info);

        if (inputKeyMaterial.Length < 16)
            throw new ArgumentException("Input key material is too short.", nameof(inputKeyMaterial));
        if (outputLengthBytes is <= 0 or > 255 * 32)
            throw new ArgumentOutOfRangeException(nameof(outputLengthBytes));

        byte[] output = new byte[outputLengthBytes];

        long start = Stopwatch.GetTimestamp();
        HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKeyMaterial, output, salt, info);
        TimeSpan elapsed = Stopwatch.GetElapsedTime(start);

        return new HkdfDeriveResult(
            CryptographicConstants.KdfAlgorithm,
            output,
            elapsed.TotalMilliseconds,
            (long)Math.Round(elapsed.TotalMicroseconds));
    }
}
