using System.Diagnostics;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace PqHealthVault.Web.Cryptography;

/// <summary>
/// NIST FIPS 204 ML-DSA-65 digital signature service backed by BouncyCastle.Cryptography.
/// </summary>
public sealed class MlDsaService : IMlDsaService
{
    private static readonly MLDsaParameters Parameters = MLDsaParameters.ml_dsa_65;

    public string AlgorithmName => CryptographicConstants.DsaAlgorithm;

    public PqcKeyPairResult GenerateKeyPair()
    {
        var random = new SecureRandom();
        var generator = new MLDsaKeyPairGenerator();
        generator.Init(new MLDsaKeyGenerationParameters(random, Parameters));

        long start = Stopwatch.GetTimestamp();
        AsymmetricCipherKeyPair keyPair = generator.GenerateKeyPair();
        TimeSpan elapsed = Stopwatch.GetElapsedTime(start);

        var pub = (MLDsaPublicKeyParameters)keyPair.Public;
        var priv = (MLDsaPrivateKeyParameters)keyPair.Private;

        return new PqcKeyPairResult(
            AlgorithmName,
            pub.GetEncoded(),
            priv.GetEncoded(),
            elapsed.TotalMilliseconds,
            (long)Math.Round(elapsed.TotalMicroseconds));
    }

    public MlDsaSignResult Sign(byte[] privateKey, byte[] message)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(message);

        MLDsaPrivateKeyParameters privKey = MLDsaPrivateKeyParameters.FromEncoding(Parameters, privateKey);
        var signer = new MLDsaSigner(Parameters, deterministic: false);

        long start = Stopwatch.GetTimestamp();
        signer.Init(forSigning: true, new ParametersWithRandom(privKey, new SecureRandom()));
        signer.BlockUpdate(message, 0, message.Length);
        byte[] signature = signer.GenerateSignature();
        TimeSpan elapsed = Stopwatch.GetElapsedTime(start);

        return new MlDsaSignResult(
            AlgorithmName,
            signature,
            elapsed.TotalMilliseconds,
            (long)Math.Round(elapsed.TotalMicroseconds));
    }

    public MlDsaVerifyResult Verify(byte[] publicKey, byte[] message, byte[] signature)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(signature);

        if (signature.Length != CryptographicConstants.MlDsa65SignatureBytes)
        {
            return new MlDsaVerifyResult(AlgorithmName, IsValid: false, ElapsedMs: 0, ElapsedMicroseconds: 0);
        }

        MLDsaPublicKeyParameters pubKey = MLDsaPublicKeyParameters.FromEncoding(Parameters, publicKey);
        var verifier = new MLDsaSigner(Parameters, deterministic: false);

        long start = Stopwatch.GetTimestamp();
        verifier.Init(forSigning: false, pubKey);
        verifier.BlockUpdate(message, 0, message.Length);
        bool valid = verifier.VerifySignature(signature);
        TimeSpan elapsed = Stopwatch.GetElapsedTime(start);

        return new MlDsaVerifyResult(
            AlgorithmName,
            valid,
            elapsed.TotalMilliseconds,
            (long)Math.Round(elapsed.TotalMicroseconds));
    }
}
