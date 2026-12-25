namespace PqHealthVault.Web.Cryptography;

public static class CryptographicConstants
{
    // Algorithm identifiers persisted with metadata for crypto agility
    public const string AeadAlgorithm = "AES-256-GCM";
    public const string KemAlgorithm = "ML-KEM-768";
    public const string DsaAlgorithm = "ML-DSA-65";
    public const string KdfAlgorithm = "HKDF-SHA256";
    public const string KeyWrapAlgorithm = "AES-256-GCM-WRAP";
    public const string PrivateKeyProtectionAlgorithm = "AES-256-GCM-MASTER-KEK";

    // NIST FIPS 203 / FIPS 204 / FIPS 197 sizes (bytes)
    public const int DekSizeBytes = 32;            // 256-bit AES key
    public const int KekSizeBytes = 32;            // 256-bit derived KEK
    public const int GcmNonceSizeBytes = 12;       // 96-bit unique GCM nonce
    public const int GcmTagSizeBytes = 16;         // 128-bit GCM authentication tag
    public const int HkdfSaltSizeBytes = 32;       // 256-bit salt per wrap
    public const int MasterKeySizeBytes = 32;      // 256-bit private-key protector master KEK

    // Domain-separation labels & canonical serialization versions
    public const string CanonicalSignatureVersion = "PQHV-SIG-v1";
    public const string CanonicalAadVersion = "PQHV-AAD-v1";
    public const string CanonicalWrapAadVersion = "PQHV-WRAP-AAD-v1";
    public const string CanonicalPrivKeyAadVersion = "PQHV-PRIVKEY-AAD-v1";
    public const string HkdfDekWrapInfoPrefix = "PqHealthVault/v1/DEK-WRAP";

    // Expected ML-KEM-768 & ML-DSA-65 sizes (FIPS 203 / FIPS 204) for sanity checks
    public const int MlKem768PublicKeyBytes = 1184;
    public const int MlKem768CiphertextBytes = 1088;
    public const int MlKem768SharedSecretBytes = 32;
    public const int MlDsa65PublicKeyBytes = 1952;
    public const int MlDsa65SignatureBytes = 3309;
}
