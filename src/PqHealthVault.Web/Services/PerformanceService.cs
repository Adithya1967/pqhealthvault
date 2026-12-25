using System.Diagnostics;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Cryptography;
using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;

namespace PqHealthVault.Web.Services;

public sealed class PerformanceService : IPerformanceService
{
    private readonly ApplicationDbContext _db;
    private readonly IAesGcmService _aes;
    private readonly IMlKemService _mlKem;
    private readonly IMlDsaService _mlDsa;
    private readonly IHkdfService _hkdf;
    private readonly IKeyWrappingService _keyWrap;
    private readonly IAuditService _audit;

    public PerformanceService(
        ApplicationDbContext db,
        IAesGcmService aes,
        IMlKemService mlKem,
        IMlDsaService mlDsa,
        IHkdfService hkdf,
        IKeyWrappingService keyWrap,
        IAuditService audit)
    {
        _db = db;
        _aes = aes;
        _mlKem = mlKem;
        _mlDsa = mlDsa;
        _hkdf = hkdf;
        _keyWrap = keyWrap;
        _audit = audit;
    }

    public async Task RecordAsync(
        string operationType,
        string algorithm,
        double elapsedMs,
        long elapsedMicroseconds,
        long inputSizeBytes,
        long outputSizeBytes,
        long overheadBytes = 0,
        bool isEndToEnd = false,
        string outcome = "Success",
        Guid? documentId = null,
        Guid? documentVersionId = null,
        string? userId = null,
        string? notes = null,
        CancellationToken cancellationToken = default)
    {
        _db.PerformanceMetrics.Add(new PerformanceMetric
        {
            OperationType = operationType,
            Algorithm = algorithm,
            ElapsedMs = Math.Round(elapsedMs, 4),
            ElapsedMicroseconds = elapsedMicroseconds,
            InputSizeBytes = inputSizeBytes,
            OutputSizeBytes = outputSizeBytes,
            OverheadBytes = overheadBytes,
            IsEndToEnd = isEndToEnd,
            Outcome = outcome,
            DocumentId = documentId,
            DocumentVersionId = documentVersionId,
            UserId = userId,
            Notes = notes,
            RecordedAtUtc = DateTime.UtcNow
        });

        await _db.SaveChangesAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<PerformanceSummaryRow>> GetSummaryAsync(CancellationToken cancellationToken = default)
    {
        var metrics = await _db.PerformanceMetrics
            .AsNoTracking()
            .Where(m => m.Outcome == "Success")
            .ToListAsync(cancellationToken);

        return metrics
            .GroupBy(m => new { m.OperationType, m.Algorithm, m.IsEndToEnd })
            .Select(g => new PerformanceSummaryRow(
                g.Key.OperationType,
                g.Key.Algorithm,
                g.Key.IsEndToEnd,
                g.Count(),
                Math.Round(g.Average(x => x.ElapsedMs), 4),
                Math.Round(g.Min(x => x.ElapsedMs), 4),
                Math.Round(g.Max(x => x.ElapsedMs), 4),
                Math.Round(g.Average(x => x.InputSizeBytes), 0),
                Math.Round(g.Average(x => x.OverheadBytes), 0)))
            .OrderBy(r => r.IsEndToEnd)
            .ThenBy(r => r.OperationType)
            .ToList();
    }

    public async Task<BenchmarkRunSummary> RunSyntheticBenchmarkAsync(string? triggeredByUserId, CancellationToken cancellationToken = default)
    {
        long totalStart = Stopwatch.GetTimestamp();
        var sizeConfigs = new (string Label, int Bytes)[]
        {
            ("Small (1 KB)", 1024),
            ("Medium (64 KB)", 64 * 1024),
            ("Large (512 KB)", 512 * 1024)
        };

        var results = new List<BenchmarkSizeResult>();
        int recorded = 0;

        foreach (var (label, sizeBytes) in sizeConfigs)
        {
            cancellationToken.ThrowIfCancellationRequested();

            // Synthetic random bytes (zero real patient data)
            byte[] payload = RandomNumberGenerator.GetBytes(sizeBytes);
            byte[] dek = _aes.GenerateDek();
            byte[] nonce = _aes.GenerateNonce();
            byte[] aad = CanonicalMetadataBuilder.BuildDocumentAad(new CanonicalAadInput(
                Guid.NewGuid(), Guid.NewGuid(), 1, "benchmark", "application/octet-stream", ".bin", sizeBytes));

            var kemKp = _mlKem.GenerateKeyPair();
            var dsaKp = _mlDsa.GenerateKeyPair();
            var enc = _aes.Encrypt(payload, dek, nonce, aad);
            var kemEnc = _mlKem.Encapsulate(kemKp.PublicKey);
            byte[] salt = _hkdf.GenerateSalt();
            byte[] info = System.Text.Encoding.UTF8.GetBytes($"PqHealthVault/benchmark/{label}");
            var hkdfRes = _hkdf.DeriveKey(kemEnc.SharedSecret, salt, info);
            var wrapRes = _keyWrap.WrapDek(dek, hkdfRes.DerivedKey, aad);

            byte[] ctHash = CanonicalMetadataBuilder.ComputeSha256(enc.Ciphertext);
            byte[] aadHash = CanonicalMetadataBuilder.ComputeSha256(aad);
            byte[] sigPayload = CanonicalMetadataBuilder.BuildSignaturePayload(new CanonicalSignatureInput(
                Guid.NewGuid(), Guid.NewGuid(), 1, "benchmark", "bench-key",
                _mlKem.AlgorithmName, _mlDsa.AlgorithmName, CryptographicConstants.AeadAlgorithm, CryptographicConstants.KdfAlgorithm,
                enc.Nonce, enc.AuthTag, aadHash, ctHash, DateTime.UtcNow.Ticks, sizeBytes, "application/octet-stream"));

            var signRes = _mlDsa.Sign(dsaKp.PrivateKey, sigPayload);
            var verifyRes = _mlDsa.Verify(dsaKp.PublicKey, sigPayload, signRes.Signature);
            var kemDec = _mlKem.Decapsulate(kemKp.PrivateKey, kemEnc.Ciphertext);
            var hkdfDec = _hkdf.DeriveKey(kemDec.SharedSecret, salt, info);
            var unwrapRes = _keyWrap.UnwrapDek(wrapRes.WrappedKey, hkdfDec.DerivedKey, wrapRes.Nonce, wrapRes.AuthTag, aad);
            var dec = _aes.Decrypt(enc.Ciphertext, unwrapRes.Plaintext, enc.Nonce, enc.AuthTag, aad);

            if (!verifyRes.IsValid || !payload.AsSpan().SequenceEqual(dec.Plaintext))
                throw new CryptographicException($"Benchmark integrity check failed for {label}.");

            long overheadBytes = enc.Nonce.Length + enc.AuthTag.Length + kemEnc.Ciphertext.Length +
                                 salt.Length + wrapRes.WrappedKey.Length + wrapRes.Nonce.Length +
                                 wrapRes.AuthTag.Length + signRes.Signature.Length;

            string note = $"Live Benchmark: {label}";
            var batch = new List<PerformanceMetric>
            {
                Metric("ML-KEM KeyGen", _mlKem.AlgorithmName, kemKp.ElapsedMs, kemKp.ElapsedMicroseconds, 0, kemKp.PublicKey.Length, 0, note, triggeredByUserId),
                Metric("ML-KEM Encapsulate", _mlKem.AlgorithmName, kemEnc.ElapsedMs, kemEnc.ElapsedMicroseconds, kemKp.PublicKey.Length, kemEnc.Ciphertext.Length, kemEnc.Ciphertext.Length, note, triggeredByUserId),
                Metric("ML-KEM Decapsulate", _mlKem.AlgorithmName, kemDec.ElapsedMs, kemDec.ElapsedMicroseconds, kemEnc.Ciphertext.Length, kemDec.SharedSecret.Length, 0, note, triggeredByUserId),
                Metric("ML-DSA KeyGen", _mlDsa.AlgorithmName, dsaKp.ElapsedMs, dsaKp.ElapsedMicroseconds, 0, dsaKp.PublicKey.Length, 0, note, triggeredByUserId),
                Metric("ML-DSA Sign", _mlDsa.AlgorithmName, signRes.ElapsedMs, signRes.ElapsedMicroseconds, sigPayload.Length, signRes.Signature.Length, signRes.Signature.Length, note, triggeredByUserId),
                Metric("ML-DSA Verify", _mlDsa.AlgorithmName, verifyRes.ElapsedMs, verifyRes.ElapsedMicroseconds, sigPayload.Length + signRes.Signature.Length, 0, 0, note, triggeredByUserId),
                Metric("AES-256-GCM Encrypt", CryptographicConstants.AeadAlgorithm, enc.ElapsedMs, enc.ElapsedMicroseconds, sizeBytes, enc.Ciphertext.Length, enc.Nonce.Length + enc.AuthTag.Length, note, triggeredByUserId),
                Metric("AES-256-GCM Decrypt", CryptographicConstants.AeadAlgorithm, dec.ElapsedMs, dec.ElapsedMicroseconds, enc.Ciphertext.Length, dec.Plaintext.Length, 0, note, triggeredByUserId),
                Metric("HKDF-SHA256 Derive", CryptographicConstants.KdfAlgorithm, hkdfRes.ElapsedMs, hkdfRes.ElapsedMicroseconds, kemEnc.SharedSecret.Length, hkdfRes.DerivedKey.Length, salt.Length, note, triggeredByUserId)
            };

            _db.PerformanceMetrics.AddRange(batch);
            recorded += batch.Count;

            // Zero sensitive benchmark buffers
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(kemEnc.SharedSecret);
            CryptographicOperations.ZeroMemory(kemDec.SharedSecret);
            CryptographicOperations.ZeroMemory(hkdfRes.DerivedKey);
            CryptographicOperations.ZeroMemory(hkdfDec.DerivedKey);
            CryptographicOperations.ZeroMemory(unwrapRes.Plaintext);
            CryptographicOperations.ZeroMemory(kemKp.PrivateKey);
            CryptographicOperations.ZeroMemory(dsaKp.PrivateKey);

            results.Add(new BenchmarkSizeResult(
                label, sizeBytes, enc.Ciphertext.Length, overheadBytes,
                Math.Round(enc.ElapsedMs, 4), Math.Round(dec.ElapsedMs, 4),
                Math.Round(kemKp.ElapsedMs, 4), Math.Round(kemEnc.ElapsedMs, 4), Math.Round(kemDec.ElapsedMs, 4),
                Math.Round(hkdfRes.ElapsedMs, 4),
                Math.Round(dsaKp.ElapsedMs, 4), Math.Round(signRes.ElapsedMs, 4), Math.Round(verifyRes.ElapsedMs, 4)));
        }

        await _db.SaveChangesAsync(cancellationToken);
        double totalMs = Stopwatch.GetElapsedTime(totalStart).TotalMilliseconds;

        await _audit.LogAsync(
            AuditEventTypes.BenchmarkExecuted,
            AuditOutcome.Success,
            $"Executed live synthetic PQC benchmark suite across 3 payload sizes ({recorded} timings recorded).",
            userId: triggeredByUserId,
            durationMs: Math.Round(totalMs, 2),
            cancellationToken: cancellationToken);

        return new BenchmarkRunSummary(recorded, Math.Round(totalMs, 2), results);
    }

    private static PerformanceMetric Metric(string op, string alg, double ms, long us, long input, long output, long overhead, string note, string? userId) =>
        new()
        {
            OperationType = op,
            Algorithm = alg,
            ElapsedMs = Math.Round(ms, 4),
            ElapsedMicroseconds = us,
            InputSizeBytes = input,
            OutputSizeBytes = output,
            OverheadBytes = overhead,
            IsEndToEnd = false,
            Outcome = "Success",
            Notes = note,
            UserId = userId,
            RecordedAtUtc = DateTime.UtcNow
        };
}
