using System.Security.Cryptography;
using System.Text;

namespace PqHealthVault.Web.Cryptography;

/// <summary>
/// Builds deterministic, length-prefixed canonical byte representations for
/// AES-GCM Associated Data, ML-DSA signed payloads, HKDF context info,
/// and private-key protection AAD.
/// Sharing/revocation state is deliberately excluded from the signed payload
/// so granting or revoking recipients never invalidates the original signature.
/// </summary>
public static class CanonicalMetadataBuilder
{
    public static byte[] BuildDocumentAad(CanonicalAadInput input)
    {
        using var ms = new MemoryStream(256);
        using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);

        WriteString(bw, CryptographicConstants.CanonicalAadVersion);
        WriteBytes(bw, input.DocumentId.ToByteArray());
        WriteBytes(bw, input.VersionId.ToByteArray());
        bw.Write(input.VersionNumber);
        WriteString(bw, input.OwnerUserId);
        WriteString(bw, input.ContentType);
        WriteString(bw, input.SafeFileExtension);
        bw.Write(input.OriginalSizeBytes);
        bw.Flush();

        return ms.ToArray();
    }

    public static byte[] BuildSignaturePayload(CanonicalSignatureInput input)
    {
        using var ms = new MemoryStream(512);
        using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);

        WriteString(bw, CryptographicConstants.CanonicalSignatureVersion);
        WriteBytes(bw, input.DocumentId.ToByteArray());
        WriteBytes(bw, input.VersionId.ToByteArray());
        bw.Write(input.VersionNumber);
        WriteString(bw, input.UploaderUserId);
        WriteString(bw, input.SignerKeyId);
        WriteString(bw, input.KemAlgorithm);
        WriteString(bw, input.DsaAlgorithm);
        WriteString(bw, input.AeadAlgorithm);
        WriteString(bw, input.KdfAlgorithm);
        WriteBytes(bw, input.AesNonce);
        WriteBytes(bw, input.AesAuthTag);
        WriteBytes(bw, input.AadHashSha256);
        WriteBytes(bw, input.CiphertextHashSha256);
        bw.Write(input.CreatedAtUtcTicks);
        bw.Write(input.OriginalSizeBytes);
        WriteString(bw, input.ContentType);
        bw.Flush();

        return ms.ToArray();
    }

    public static string BuildHkdfInfoString(Guid documentId, Guid versionId, string recipientUserId, string recipientKemKeyId)
    {
        return $"{CryptographicConstants.HkdfDekWrapInfoPrefix}|doc={documentId:N}|ver={versionId:N}|rcpt={recipientUserId}|key={recipientKemKeyId}";
    }

    public static byte[] BuildWrapAad(Guid documentId, Guid versionId, string recipientUserId, string recipientKemKeyId, bool isOwnerRecord)
    {
        using var ms = new MemoryStream(256);
        using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);

        WriteString(bw, CryptographicConstants.CanonicalWrapAadVersion);
        WriteBytes(bw, documentId.ToByteArray());
        WriteBytes(bw, versionId.ToByteArray());
        WriteString(bw, recipientUserId);
        WriteString(bw, recipientKemKeyId);
        bw.Write(isOwnerRecord);
        bw.Flush();

        return ms.ToArray();
    }

    public static byte[] BuildPrivateKeyAad(string userId, string keyId, string algorithm, string keyPurpose)
    {
        using var ms = new MemoryStream(192);
        using var bw = new BinaryWriter(ms, Encoding.UTF8, leaveOpen: true);

        WriteString(bw, CryptographicConstants.CanonicalPrivKeyAadVersion);
        WriteString(bw, userId);
        WriteString(bw, keyId);
        WriteString(bw, algorithm);
        WriteString(bw, keyPurpose);
        bw.Flush();

        return ms.ToArray();
    }

    public static byte[] ComputeSha256(ReadOnlySpan<byte> data)
    {
        return SHA256.HashData(data);
    }

    public static string ComputeShortFingerprint(ReadOnlySpan<byte> publicKeyBytes)
    {
        byte[] hash = SHA256.HashData(publicKeyBytes);
        return Convert.ToHexString(hash.AsSpan(0, 8));
    }

    private static void WriteString(BinaryWriter bw, string value)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(value ?? string.Empty);
        bw.Write(bytes.Length);
        bw.Write(bytes);
    }

    private static void WriteBytes(BinaryWriter bw, byte[] value)
    {
        bw.Write(value.Length);
        bw.Write(value);
    }
}
