namespace PqHealthVault.Web.Cryptography;

public sealed record AesGcmEncryptionResult(
    byte[] Ciphertext,
    byte[] Nonce,
    byte[] AuthTag,
    double ElapsedMs,
    long ElapsedMicroseconds);

public sealed record AesGcmDecryptionResult(
    byte[] Plaintext,
    double ElapsedMs,
    long ElapsedMicroseconds);

public sealed record PqcKeyPairResult(
    string Algorithm,
    byte[] PublicKey,
    byte[] PrivateKey,
    double ElapsedMs,
    long ElapsedMicroseconds);

public sealed record MlKemEncapsulationResult(
    string Algorithm,
    byte[] Ciphertext,
    byte[] SharedSecret,
    double ElapsedMs,
    long ElapsedMicroseconds);

public sealed record MlKemDecapsulationResult(
    string Algorithm,
    byte[] SharedSecret,
    double ElapsedMs,
    long ElapsedMicroseconds);

public sealed record MlDsaSignResult(
    string Algorithm,
    byte[] Signature,
    double ElapsedMs,
    long ElapsedMicroseconds);

public sealed record MlDsaVerifyResult(
    string Algorithm,
    bool IsValid,
    double ElapsedMs,
    long ElapsedMicroseconds);

public sealed record HkdfDeriveResult(
    string Algorithm,
    byte[] DerivedKey,
    double ElapsedMs,
    long ElapsedMicroseconds);

public sealed record KeyWrapResult(
    byte[] WrappedKey,
    byte[] Nonce,
    byte[] AuthTag,
    double ElapsedMs,
    long ElapsedMicroseconds);

public sealed record ProtectedPrivateKeyBlob(
    byte[] Ciphertext,
    byte[] Nonce,
    byte[] AuthTag,
    string ProtectionAlgorithm);

public sealed record CanonicalAadInput(
    Guid DocumentId,
    Guid VersionId,
    int VersionNumber,
    string OwnerUserId,
    string ContentType,
    string SafeFileExtension,
    long OriginalSizeBytes);

public sealed record CanonicalSignatureInput(
    Guid DocumentId,
    Guid VersionId,
    int VersionNumber,
    string UploaderUserId,
    string SignerKeyId,
    string KemAlgorithm,
    string DsaAlgorithm,
    string AeadAlgorithm,
    string KdfAlgorithm,
    byte[] AesNonce,
    byte[] AesAuthTag,
    byte[] AadHashSha256,
    byte[] CiphertextHashSha256,
    long CreatedAtUtcTicks,
    long OriginalSizeBytes,
    string ContentType);
