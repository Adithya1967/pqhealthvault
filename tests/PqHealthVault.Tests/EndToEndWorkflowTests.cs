using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PqHealthVault.Web.Cryptography;
using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;
using PqHealthVault.Web.Services;
using PqHealthVault.Web.Storage;

namespace PqHealthVault.Tests;

public sealed class EndToEndWorkflowTests : IDisposable
{
    private readonly string _tempRoot;

    public EndToEndWorkflowTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "PqHealthVaultTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
    }

    private ServiceProvider BuildServiceProvider()
    {
        var dbPath = Path.Combine(_tempRoot, "db", "test.db");
        Directory.CreateDirectory(Path.GetDirectoryName(dbPath)!);

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:DefaultConnection"] = $"Data Source={dbPath}",
                ["Storage:EncryptedFilesPath"] = Path.Combine(_tempRoot, "encrypted"),
                ["Security:KeyStorePath"] = Path.Combine(_tempRoot, "keystore"),
                ["Security:DataProtectionKeysPath"] = Path.Combine(_tempRoot, "dataprotection"),
                ["Security:SeedDemoData"] = "false"
            })
            .Build();

        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(config);
        services.AddSingleton<IHostEnvironment>(new FakeHostEnv(_tempRoot));
        services.AddLogging(b => b.SetMinimumLevel(LogLevel.Warning));

        services.AddDbContext<ApplicationDbContext>(o => o.UseSqlite($"Data Source={dbPath}"));
        services.AddIdentityCore<ApplicationUser>()
            .AddRoles<IdentityRole>()
            .AddEntityFrameworkStores<ApplicationDbContext>();

        services.AddSingleton<IAesGcmService, AesGcmService>();
        services.AddSingleton<IMlKemService, MlKemService>();
        services.AddSingleton<IMlDsaService, MlDsaService>();
        services.AddSingleton<IHkdfService, HkdfService>();
        services.AddSingleton<IKeyWrappingService, KeyWrappingService>();
        services.AddSingleton<IPrivateKeyProtector, LocalMasterKeyPrivateKeyProtector>();
        services.AddSingleton<IFileStorageService, LocalEncryptedFileStorageService>();
        services.AddSingleton<IFileValidationService, FileValidationService>();
        services.AddScoped<IAuditService, AuditService>();
        services.AddScoped<IPerformanceService, PerformanceService>();
        services.AddScoped<IKeyManagementService, KeyManagementService>();
        services.AddScoped<IDocumentService, DocumentService>();
        services.AddScoped<ISharingService, SharingService>();

        return services.BuildServiceProvider();
    }

    private sealed class FakeHostEnv(string contentRoot) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Development;
        public string ApplicationName { get; set; } = "PqHealthVault.Tests";
        public string ContentRootPath { get; set; } = contentRoot;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private static async Task<ApplicationUser> CreateUserWithKeysAsync(IServiceProvider sp, string email, string name, string role)
    {
        var roleMgr = sp.GetRequiredService<RoleManager<IdentityRole>>();
        if (!await roleMgr.RoleExistsAsync(role))
            await roleMgr.CreateAsync(new IdentityRole(role));

        var userMgr = sp.GetRequiredService<UserManager<ApplicationUser>>();
        var user = new ApplicationUser { UserName = email, Email = email, FullName = name, Department = "Test", IsActive = true };
        var res = await userMgr.CreateAsync(user, "TestPass!2026");
        Assert.True(res.Succeeded, string.Join("; ", res.Errors.Select(e => e.Description)));
        await userMgr.AddToRoleAsync(user, role);

        await sp.GetRequiredService<IKeyManagementService>().EnsureUserKeysAsync(user.Id);
        return user;
    }

    [Fact]
    public async Task FullLifecycle_Upload_Share_Download_Tamper_Revoke_RestartPersistence()
    {
        byte[] originalContent = Encoding.UTF8.GetBytes("SYNTHETIC CBC REPORT: Hemoglobin=14.1 g/dL, WBC=6.2, Platelets=250. End-to-end test marker.");
        Guid docId;
        Guid versionId;
        Guid shareId;
        string doctorId, recipientId, intruderId, adminId;
        string blobKey;

        // --- FIRST APPLICATION INSTANCE ---
        using (var sp1 = BuildServiceProvider())
        {
            using (var scope = sp1.CreateScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
                await db.Database.EnsureCreatedAsync();

                var doctor = await CreateUserWithKeysAsync(scope.ServiceProvider, "doc@test.local", "Dr Test", UserRoles.Doctor);
                var recipient = await CreateUserWithKeysAsync(scope.ServiceProvider, "rcpt@test.local", "Rcpt Test", UserRoles.AuthorizedRecipient);
                var intruder = await CreateUserWithKeysAsync(scope.ServiceProvider, "intruder@test.local", "Intruder", UserRoles.AuthorizedRecipient);
                var admin = await CreateUserWithKeysAsync(scope.ServiceProvider, "admin@test.local", "Admin", UserRoles.Administrator);

                doctorId = doctor.Id;
                recipientId = recipient.Id;
                intruderId = intruder.Id;
                adminId = admin.Id;

                var docSvc = scope.ServiceProvider.GetRequiredService<IDocumentService>();
                var shareSvc = scope.ServiceProvider.GetRequiredService<ISharingService>();
                var storage = scope.ServiceProvider.GetRequiredService<IFileStorageService>();

                // 1. Upload produces ciphertext (not plaintext)
                var uploadRes = await docSvc.UploadNewDocumentAsync(new UploadDocumentRequest(
                    doctor.Id, "Test CBC Report", "Synthetic", "Laboratory Result",
                    "cbc_test.txt", originalContent, "v1", "127.0.0.1", UserRoles.Doctor));
                Assert.True(uploadRes.Success);
                docId = uploadRes.DocumentId!.Value;
                versionId = uploadRes.VersionId!.Value;

                var ver = await db.DocumentVersions.Include(v => v.CryptoMetadata).FirstAsync(v => v.Id == versionId);
                blobKey = ver.StorageBlobKey;
                byte[] storedBytes = await storage.ReadEncryptedBlobAsync(blobKey);
                Assert.NotEqual(originalContent, storedBytes);
                Assert.DoesNotContain("SYNTHETIC CBC REPORT", Encoding.UTF8.GetString(storedBytes));

                // 2. Owner recovers byte-for-byte identical document
                var ownerDl = await docSvc.DownloadDocumentVersionAsync(versionId, doctor.Id, doctor.Email, UserRoles.Doctor, "127.0.0.1");
                Assert.True(ownerDl.Success);
                Assert.True(ownerDl.SignatureVerified);
                Assert.Equal(originalContent, ownerDl.Plaintext);

                // 3. Unauthorized user AND Administrator cannot download
                var unauthDl = await docSvc.DownloadDocumentVersionAsync(versionId, intruder.Id, intruder.Email, UserRoles.AuthorizedRecipient, "127.0.0.1");
                Assert.False(unauthDl.Success);
                Assert.True(unauthDl.IsUnauthorized);

                var adminDl = await docSvc.DownloadDocumentVersionAsync(versionId, admin.Id, admin.Email, UserRoles.Administrator, "127.0.0.1");
                Assert.False(adminDl.Success);
                Assert.True(adminDl.IsUnauthorized);

                // 4. Sharing creates a recipient-specific key record WITHOUT duplicating the encrypted blob
                string[] blobsBefore = Directory.GetFiles(Path.Combine(_tempRoot, "encrypted"), "*.enc", SearchOption.AllDirectories);
                var shareRes = await shareSvc.ShareVersionAsync(versionId, doctor.Id, recipient.Id, "Referral", DateTime.UtcNow.AddDays(7), "127.0.0.1", UserRoles.Doctor);
                Assert.True(shareRes.Success);
                shareId = shareRes.SharePermissionId!.Value;

                string[] blobsAfter = Directory.GetFiles(Path.Combine(_tempRoot, "encrypted"), "*.enc", SearchOption.AllDirectories);
                Assert.Equal(blobsBefore.Length, blobsAfter.Length);

                // 5. Original ML-DSA signature remains valid after sharing
                var sigCheck = await docSvc.VerifyVersionSignatureAsync(versionId, recipient.Id, recipient.Email, UserRoles.AuthorizedRecipient, "127.0.0.1");
                Assert.True(sigCheck.IsValid);

                // 6. Authorized recipient downloads byte-for-byte identical plaintext
                var rcptDl = await docSvc.DownloadDocumentVersionAsync(versionId, recipient.Id, recipient.Email, UserRoles.AuthorizedRecipient, "127.0.0.1");
                Assert.True(rcptDl.Success);
                Assert.Equal(originalContent, rcptDl.Plaintext);

                // 7. Verify private keys stored in DB are NOT raw unprotected keys (they are AES-GCM wrapped)
                var keys = await db.UserCryptoKeys.AsNoTracking().Where(k => k.UserId == doctor.Id).ToListAsync();
                Assert.Equal(2, keys.Count);
                Assert.All(keys, k =>
                {
                    Assert.NotEmpty(k.ProtectedPrivateKeyBytes);
                    Assert.Equal(12, k.PrivateKeyNonce.Length);
                    Assert.Equal(16, k.PrivateKeyAuthTag.Length);
                });

                // 8. Verify audit logs and performance metrics reflect real operations and contain no plaintext
                var logs = await db.AuditLogs.AsNoTracking().ToListAsync();
                Assert.NotEmpty(logs);
                Assert.All(logs, l => Assert.DoesNotContain("Hemoglobin=14.1", l.Details));
                var metrics = await db.PerformanceMetrics.AsNoTracking().ToListAsync();
                Assert.NotEmpty(metrics);
                Assert.Contains(metrics, m => m.OperationType == "ML-KEM Encapsulate");
                Assert.Contains(metrics, m => m.OperationType == "ML-DSA Sign");
                Assert.Contains(metrics, m => m.OperationType == "Upload End-to-End" && m.IsEndToEnd);
            }
        }

        // --- SIMULATED APPLICATION RESTART (completely fresh DI container & protector) ---
        using (var sp2 = BuildServiceProvider())
        {
            using (var scope = sp2.CreateScope())
            {
                var docSvc = scope.ServiceProvider.GetRequiredService<IDocumentService>();
                var shareSvc = scope.ServiceProvider.GetRequiredService<ISharingService>();
                var storage = scope.ServiceProvider.GetRequiredService<IFileStorageService>();
                var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

                // 9. Access persists across restart!
                var afterRestartDl = await docSvc.DownloadDocumentVersionAsync(versionId, recipientId, "rcpt@test.local", UserRoles.AuthorizedRecipient, "127.0.0.1");
                Assert.True(afterRestartDl.Success);
                Assert.Equal(originalContent, afterRestartDl.Plaintext);

                // 10. Revocation blocks future retrieval immediately
                var revokeRes = await shareSvc.RevokeShareAsync(shareId, doctorId, UserRoles.Doctor, "127.0.0.1");
                Assert.True(revokeRes.Success);

                var postRevokeDl = await docSvc.DownloadDocumentVersionAsync(versionId, recipientId, "rcpt@test.local", UserRoles.AuthorizedRecipient, "127.0.0.1");
                Assert.False(postRevokeDl.Success);
                Assert.True(postRevokeDl.IsUnauthorized);

                // 11. Tampering ciphertext causes ML-DSA signature failure BEFORE decryption
                byte[] ctBytes = await storage.ReadEncryptedBlobAsync(blobKey);
                byte[] corrupted = ctBytes.ToArray();
                corrupted[0] ^= 0xFF;
                await storage.OverwriteBlobForTamperTestAsync(blobKey, corrupted);

                var tamperDl = await docSvc.DownloadDocumentVersionAsync(versionId, doctorId, "doc@test.local", UserRoles.Doctor, "127.0.0.1");
                Assert.False(tamperDl.Success);
                Assert.True(tamperDl.IsIntegrityFailure);
                Assert.Null(tamperDl.Plaintext);

                // Restore original ciphertext and corrupt signature bytes directly
                await storage.OverwriteBlobForTamperTestAsync(blobKey, ctBytes);
                var meta = await db.CryptoMetadata.FirstAsync(m => m.DocumentVersionId == versionId);
                meta.SignatureBytes[5] ^= 0xAA;
                await db.SaveChangesAsync();

                var badSigDl = await docSvc.DownloadDocumentVersionAsync(versionId, doctorId, "doc@test.local", UserRoles.Doctor, "127.0.0.1");
                Assert.False(badSigDl.Success);
                Assert.True(badSigDl.IsIntegrityFailure);
                Assert.Null(badSigDl.Plaintext);

                // Prevent unused variable warning
                Assert.NotNull(intruderId);
                Assert.NotNull(adminId);
                Assert.NotEqual(Guid.Empty, docId);
            }
        }
    }

    [Fact]
    public async Task FileValidation_And_PathTraversal_Defenses()
    {
        var config = new ConfigurationBuilder().Build();
        var validator = new FileValidationService(config);

        Assert.False(validator.Validate("malware.exe", Encoding.UTF8.GetBytes("MZ")).IsValid);
        Assert.False(validator.Validate("fake.pdf", Encoding.UTF8.GetBytes("not a pdf")).IsValid);
        Assert.True(validator.Validate("valid.pdf", Encoding.ASCII.GetBytes("%PDF-1.7\n%synthetic")).IsValid);
        Assert.False(validator.Validate("empty.txt", []).IsValid);

        var storage = new LocalEncryptedFileStorageService(
            new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Storage:EncryptedFilesPath"] = Path.Combine(_tempRoot, "encrypted_pt")
            }).Build(),
            new FakeHostEnv(_tempRoot),
            LoggerFactory.Create(_ => { }).CreateLogger<LocalEncryptedFileStorageService>());

        await Assert.ThrowsAsync<ArgumentException>(async () => await storage.ReadEncryptedBlobAsync("../../etc/passwd"));
        await Assert.ThrowsAsync<ArgumentException>(async () => await storage.ReadEncryptedBlobAsync("..\\windows\\win.ini"));
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
                Directory.Delete(_tempRoot, recursive: true);
        }
        catch { /* SQLite connection pooling may briefly hold file handle on Windows */ }
    }
}
