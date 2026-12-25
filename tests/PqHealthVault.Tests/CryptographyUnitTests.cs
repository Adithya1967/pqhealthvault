using System.Security.Cryptography;
using System.Text;
using PqHealthVault.Web.Cryptography;

namespace PqHealthVault.Tests;

public sealed class CryptographyUnitTests
{
    private readonly IAesGcmService _aes = new AesGcmService();
    private readonly IMlKemService _mlKem = new MlKemService();
    private readonly IMlDsaService _mlDsa = new MLDsaServiceWrapper();
    private readonly IHkdfService _hkdf = new HkdfService();
    private readonly IKeyWrappingService _keyWrap = new KeyWrappingService();

    // Small helper to verify DI-free direct construction
    private sealed class MLDsaServiceWrapper : IMlDsaService
    {
        private readonly MlDsaService _inner = new();
        public string AlgorithmName => _inner.AlgorithmName;
        public PqcKeyPairResult GenerateKeyPair() => _inner.GenerateKeyPair();
        public MlDsaSignResult Sign(byte[] privateKey, byte[] message) => _inner.Sign(privateKey, message);
        public MlDsaVerifyResult Verify(byte[] publicKey, byte[] message, byte[] signature) => _inner.Verify(publicKey, message, signature);
    }

    [Fact]
    public void MlKem768_KeyGen_Encapsulate_Decapsulate_MatchesSharedSecret()
    {
        var kp = _mlKem.GenerateKeyPair();
        Assert.Equal("ML-KEM-768", kp.Algorithm);
        Assert.Equal(CryptographicConstants.MlKem768PublicKeyBytes, kp.PublicKey.Length);
        Assert.True(kp.ElapsedMs >= 0);

        var enc = _mlKem.Encapsulate(kp.PublicKey);
        Assert.Equal(CryptographicConstants.MlKem768CiphertextBytes, enc.Ciphertext.Length);
        Assert.Equal(CryptographicConstants.MlKem768SharedSecretBytes, enc.SharedSecret.Length);

        var dec = _mlKem.Decapsulate(kp.PrivateKey, enc.Ciphertext);
        Assert.Equal(enc.SharedSecret, dec.SharedSecret);
    }

    [Fact]
    public void MlKem768_Decapsulate_WithWrongPrivateKey_ProducesDifferentSecret()
    {
        var kp1 = _mlKem.GenerateKeyPair();
        var kp2 = _mlKem.GenerateKeyPair();

        var enc = _mlKem.Encapsulate(kp1.PublicKey);
        // FIPS 203 implicit rejection returns a pseudorandom secret, NOT the sender's secret
        var dec = _mlKem.Decapsulate(kp2.PrivateKey, enc.Ciphertext);
        Assert.NotEqual(enc.SharedSecret, dec.SharedSecret);
    }

    [Fact]
    public void MlDsa65_SignAndVerify_ValidMessage_Succeeds()
    {
        var kp = _mlDsa.GenerateKeyPair();
        Assert.Equal("ML-DSA-65", kp.Algorithm);
        Assert.Equal(CryptographicConstants.MlDsa65PublicKeyBytes, kp.PublicKey.Length);

        byte[] message = Encoding.UTF8.GetBytes("Canonical protected healthcare metadata v1");
        var sig = _mlDsa.Sign(kp.PrivateKey, message);
        Assert.Equal(CryptographicConstants.MlDsa65SignatureBytes, sig.Signature.Length);

        var verify = _mlDsa.Verify(kp.PublicKey, message, sig.Signature);
        Assert.True(verify.IsValid);
    }

    [Fact]
    public void MlDsa65_Verify_RejectsModifiedMessageAndWrongKeyAndModifiedSignature()
    {
        var kp1 = _mlDsa.GenerateKeyPair();
        var kp2 = _mlDsa.GenerateKeyPair();
        byte[] message = Encoding.UTF8.GetBytes("Original clinical summary");

        var sig = _mlDsa.Sign(kp1.PrivateKey, message);

        // Modified message
        byte[] tamperedMsg = message.ToArray();
        tamperedMsg[0] ^= 0x01;
        Assert.False(_mlDsa.Verify(kp1.PublicKey, tamperedMsg, sig.Signature).IsValid);

        // Wrong public key
        Assert.False(_mlDsa.Verify(kp2.PublicKey, message, sig.Signature).IsValid);

        // Modified signature
        byte[] tamperedSig = sig.Signature.ToArray();
        tamperedSig[10] ^= 0xFF;
        Assert.False(_mlDsa.Verify(kp1.PublicKey, message, tamperedSig).IsValid);
    }

    [Fact]
    public void AesGcm_EncryptDecrypt_RoundTrips_AndRejectsTamperedCiphertextOrAad()
    {
        byte[] plaintext = Encoding.UTF8.GetBytes("Synthetic patient lab report content for AES-256-GCM test.");
        byte[] key = _aes.GenerateDek();
        byte[] nonce = _aes.GenerateNonce();
        byte[] aad = CanonicalMetadataBuilder.BuildDocumentAad(
            new CanonicalAadInput(Guid.NewGuid(), Guid.NewGuid(), 1, "owner-1", "text/plain", ".txt", plaintext.Length));

        var enc = _aes.Encrypt(plaintext, key, nonce, aad);
        Assert.NotEqual(plaintext, enc.Ciphertext);

        var dec = _aes.Decrypt(enc.Ciphertext, key, enc.Nonce, enc.AuthTag, aad);
        Assert.Equal(plaintext, dec.Plaintext);

        // Flip 1 byte of ciphertext
        byte[] tamperedCt = enc.Ciphertext.ToArray();
        tamperedCt[0] ^= 0x01;
        Assert.Throws<AuthenticationTagMismatchException>(() =>
            _aes.Decrypt(tamperedCt, key, enc.Nonce, enc.AuthTag, aad));

        // Flip 1 byte of AAD (e.g., stale version / altered metadata)
        byte[] tamperedAad = aad.ToArray();
        tamperedAad[^1] ^= 0x01;
        Assert.Throws<AuthenticationTagMismatchException>(() =>
            _aes.Decrypt(enc.Ciphertext, key, enc.Nonce, enc.AuthTag, tamperedAad));
    }

    [Fact]
    public void HkdfAndKeyWrap_ContextSeparation_PreventsCrossRecipientUnwrap()
    {
        byte[] dek = _aes.GenerateDek();
        byte[] sharedSecret = RandomNumberGenerator.GetBytes(32);
        byte[] salt = _hkdf.GenerateSalt();
        Guid docId = Guid.NewGuid();
        Guid verId = Guid.NewGuid();

        byte[] infoA = Encoding.UTF8.GetBytes(CanonicalMetadataBuilder.BuildHkdfInfoString(docId, verId, "user-a", "KEM-1"));
        byte[] infoB = Encoding.UTF8.GetBytes(CanonicalMetadataBuilder.BuildHkdfInfoString(docId, verId, "user-b", "KEM-2"));

        byte[] kekA = _hkdf.DeriveKey(sharedSecret, salt, infoA).DerivedKey;
        byte[] kekB = _hkdf.DeriveKey(sharedSecret, salt, infoB).DerivedKey;
        Assert.NotEqual(kekA, kekB);

        byte[] aadA = CanonicalMetadataBuilder.BuildWrapAad(docId, verId, "user-a", "KEM-1", isOwnerRecord: false);
        byte[] aadB = CanonicalMetadataBuilder.BuildWrapAad(docId, verId, "user-b", "KEM-2", isOwnerRecord: false);

        var wrapped = _keyWrap.WrapDek(dek, kekA, aadA);
        Assert.Equal(dek, _keyWrap.UnwrapDek(wrapped.WrappedKey, kekA, wrapped.Nonce, wrapped.AuthTag, aadA).Plaintext);
        Assert.Throws<AuthenticationTagMismatchException>(() =>
            _keyWrap.UnwrapDek(wrapped.WrappedKey, kekB, wrapped.Nonce, wrapped.AuthTag, aadB));
    }
}
