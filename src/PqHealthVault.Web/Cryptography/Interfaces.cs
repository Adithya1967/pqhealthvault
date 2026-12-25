namespace PqHealthVault.Web.Cryptography;

public interface IAesGcmService
{
    byte[] GenerateDek();
    byte[] GenerateNonce();
    AesGcmEncryptionResult Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> associatedData);
    AesGcmDecryptionResult Decrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> authTag, ReadOnlySpan<byte> associatedData);
}

public interface IMlKemService
{
    string AlgorithmName { get; }
    PqcKeyPairResult GenerateKeyPair();
    MlKemEncapsulationResult Encapsulate(byte[] recipientPublicKey);
    MlKemDecapsulationResult Decapsulate(byte[] recipientPrivateKey, byte[] kemCiphertext);
}

public interface IMlDsaService
{
    string AlgorithmName { get; }
    PqcKeyPairResult GenerateKeyPair();
    MlDsaSignResult Sign(byte[] privateKey, byte[] message);
    MlDsaVerifyResult Verify(byte[] publicKey, byte[] message, byte[] signature);
}

public interface IHkdfService
{
    byte[] GenerateSalt();
    HkdfDeriveResult DeriveKey(byte[] inputKeyMaterial, byte[] salt, byte[] info, int outputLengthBytes = CryptographicConstants.KekSizeBytes);
}

public interface IKeyWrappingService
{
    KeyWrapResult WrapDek(byte[] dek, byte[] kek, byte[] associatedData);
    AesGcmDecryptionResult UnwrapDek(byte[] wrappedDek, byte[] kek, byte[] nonce, byte[] authTag, byte[] associatedData);
}

public interface IPrivateKeyProtector
{
    string ProtectionAlgorithm { get; }
    ProtectedPrivateKeyBlob Protect(byte[] privateKeyBytes, string userId, string keyId, string algorithm, string keyPurpose);
    byte[] Unprotect(ProtectedPrivateKeyBlob protectedBlob, string userId, string keyId, string algorithm, string keyPurpose);
}
