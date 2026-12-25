using System.Diagnostics;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace PqHealthVault.Web.Cryptography;

/// <summary>
/// NIST FIPS 203 ML-KEM-768 service backed by BouncyCastle.Cryptography 2.7.0.
/// </summary>
public sealed class MlKemService : IMlKemService
{
    private static readonly MLKemParameters Parameters = MLKemParameters.ml_kem_768;

    public string AlgorithmName => CryptographicConstants.KemAlgorithm;

    public PqcKeyPairResult GenerateKeyPair()
    {
        var random = new SecureRandom();
        var generator = new MLKemKeyPairGenerator();
        generator.Init(new MLKemKeyGenerationParameters(random, Parameters));

        long start = Stopwatch.GetTimestamp();
        AsymmetricCipherKeyPair keyPair = generator.GenerateKeyPair();
        TimeSpan elapsed = Stopwatch.GetElapsedTime(start);

        var pub = (MLKemPublicKeyParameters)keyPair.Public;
        var priv = (MLKemPrivateKeyParameters)keyPair.Private;

        return new PqcKeyPairResult(
            AlgorithmName,
            pub.GetEncoded(),
            priv.GetEncoded(),
            elapsed.TotalMilliseconds,
            (long)Math.Round(elapsed.TotalMicroseconds));
    }

    public MlKemEncapsulationResult Encapsulate(byte[] recipientPublicKey)
    {
        ArgumentNullException.ThrowIfNull(recipientPublicKey);
        MLKemPublicKeyParameters pubKey = MLKemPublicKeyParameters.FromEncoding(Parameters, recipientPublicKey);

        var encapsulator = new MLKemEncapsulator(Parameters);
        var random = new SecureRandom();

        long start = Stopwatch.GetTimestamp();
        encapsulator.Init(new ParametersWithRandom(pubKey, random));
        byte[] kemCiphertext = new byte[encapsulator.EncapsulationLength];
        byte[] sharedSecret = new byte[encapsulator.SecretLength];
        encapsulator.Encapsulate(kemCiphertext, 0, kemCiphertext.Length, sharedSecret, 0, sharedSecret.Length);
        TimeSpan elapsed = Stopwatch.GetElapsedTime(start);

        return new MlKemEncapsulationResult(
            AlgorithmName,
            kemCiphertext,
            sharedSecret,
            elapsed.TotalMilliseconds,
            (long)Math.Round(elapsed.TotalMicroseconds));
    }

    public MlKemDecapsulationResult Decapsulate(byte[] recipientPrivateKey, byte[] kemCiphertext)
    {
        ArgumentNullException.ThrowIfNull(recipientPrivateKey);
        ArgumentNullException.ThrowIfNull(kemCiphertext);

        MLKemPrivateKeyParameters privKey = MLKemPrivateKeyParameters.FromEncoding(Parameters, recipientPrivateKey);
        var decapsulator = new MLKemDecapsulator(Parameters);

        long start = Stopwatch.GetTimestamp();
        decapsulator.Init(privKey);

        if (kemCiphertext.Length != decapsulator.EncapsulationLength)
        {
            throw new CryptographicException($"Invalid {AlgorithmName} ciphertext length: {kemCiphertext.Length} bytes (expected {decapsulator.EncapsulationLength}).");
        }

        byte[] sharedSecret = new byte[decapsulator.SecretLength];
        decapsulator.Decapsulate(kemCiphertext, 0, kemCiphertext.Length, sharedSecret, 0, sharedSecret.Length);
        TimeSpan elapsed = Stopwatch.GetElapsedTime(start);

        return new MlKemDecapsulationResult(
            AlgorithmName,
            sharedSecret,
            elapsed.TotalMilliseconds,
            (long)Math.Round(elapsed.TotalMicroseconds));
    }
}
