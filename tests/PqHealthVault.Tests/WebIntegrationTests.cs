using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace PqHealthVault.Tests;

public sealed class WebIntegrationTests : IDisposable
{
    private readonly string _tempRoot;
    private readonly WebApplicationFactory<Program> _factory;

    public WebIntegrationTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "PqHealthVaultWebTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);

        _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Testing");
            builder.UseSetting("ConnectionStrings:DefaultConnection", $"Data Source={Path.Combine(_tempRoot, "db", "web.db")}");
            builder.UseSetting("Storage:EncryptedFilesPath", Path.Combine(_tempRoot, "encrypted"));
            builder.UseSetting("Security:KeyStorePath", Path.Combine(_tempRoot, "keystore"));
            builder.UseSetting("Security:DataProtectionKeysPath", Path.Combine(_tempRoot, "dataprotection"));
            builder.UseSetting("Security:SeedDemoData", "true");
        });
    }

    [Fact]
    public async Task HealthEndpoint_ReportsConfiguredPqcAlgorithms()
    {
        using var client = _factory.CreateClient();
        var res = await client.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        string body = await res.Content.ReadAsStringAsync();
        Assert.Contains("ML-KEM-768", body);
        Assert.Contains("ML-DSA-65", body);
        Assert.Contains("AES-256-GCM", body);
    }

    [Fact]
    public async Task ProtectedPages_RedirectUnauthenticatedUsersToLogin()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false
        });

        string[] protectedRoutes = ["/", "/Documents", "/Documents/Upload", "/Documents/SharedWithMe", "/Audit", "/Performance", "/Admin/Users"];
        foreach (string route in protectedRoutes)
        {
            var res = await client.GetAsync(route);
            Assert.Equal(HttpStatusCode.Redirect, res.StatusCode);
            Assert.Contains("/Account/Login", res.Headers.Location?.ToString() ?? "");
        }
    }

    [Fact]
    public async Task LoginAndRegisterPages_RenderAndSendSecurityHeaders()
    {
        using var client = _factory.CreateClient();
        var login = await client.GetAsync("/Account/Login");
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        Assert.True(login.Headers.Contains("X-Content-Type-Options"));
        Assert.True(login.Headers.Contains("X-Frame-Options"));

        var register = await client.GetAsync("/Account/Register");
        Assert.Equal(HttpStatusCode.OK, register.StatusCode);
        string regHtml = await register.Content.ReadAsStringAsync();
        // Public registration must NOT offer Administrator option
        Assert.DoesNotContain("value=\"Administrator\"", regHtml);
    }

    [Fact]
    public async Task RecipientDashboard_ShowsIncomingActiveCounts_AndRenderedVersionLabels_AndLogsRevokedAccessDenials()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = true
        });

        // Helper to extract antiforgery token from a Razor page form
        static string ExtractToken(string html)
        {
            var match = System.Text.RegularExpressions.Regex.Match(
                html,
                "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"");
            Assert.True(match.Success, "Could not find antiforgery token in page HTML.");
            return match.Groups[1].Value;
        }

        // 1. Login as seeded Authorized Recipient
        string loginHtml = await client.GetStringAsync("/Account/Login");
        var loginResp = await client.PostAsync("/Account/Login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["Input.Email"] = "recipient@pqhealth.local",
            ["Input.Password"] = "PqDemo!2026",
            ["__RequestVerificationToken"] = ExtractToken(loginHtml)
        }));
        Assert.Equal(HttpStatusCode.Redirect, loginResp.StatusCode);

        // 2. Dashboard shows active incoming share (1 accessible doc, 1 incoming share) and rendered v1 (not literal v@...)
        string dashHtml = await client.GetStringAsync("/");
        Assert.DoesNotContain("v@doc.VersionNumber", dashHtml);
        Assert.DoesNotContain("v@Model.", dashHtml);
        Assert.Contains("Accessible Docs", dashHtml);
        Assert.Contains("Incoming Shares", dashHtml);
        Assert.Contains(">v1<", dashHtml);

        // 3. SharedWithMe also renders v1 cleanly
        string sharedHtml = await client.GetStringAsync("/Documents/SharedWithMe");
        Assert.DoesNotContain("v@s.DocumentVersion.VersionNumber", sharedHtml);
        Assert.Contains(">v1<", sharedHtml);

        // 4. Find the seeded doc shared with recipient, then revoke it via DB using a fresh scope
        Guid docId;
        Guid versionId;
        string docTitle;
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<PqHealthVault.Web.Data.ApplicationDbContext>();
            var userMgr = scope.ServiceProvider.GetRequiredService<Microsoft.AspNetCore.Identity.UserManager<PqHealthVault.Web.Models.ApplicationUser>>();
            var rcpt = await userMgr.FindByEmailAsync("recipient@pqhealth.local");
            Assert.NotNull(rcpt);

            var share = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(
                Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.Include(
                    Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.Include(db.SharePermissions, s => s.Document),
                    s => s.RecipientKeyRecord),
                s => s.RecipientUserId == rcpt.Id && s.Status == PqHealthVault.Web.Models.ShareStatus.Active);

            docId = share.DocumentId;
            versionId = share.DocumentVersionId;
            docTitle = share.Document.Title;

            // Verify authorized recipient can access Details and sees rendered v1
            string detailsHtml = await client.GetStringAsync($"/Documents/Details/{docId}?versionId={versionId}");
            Assert.DoesNotContain("v@Model.SelectedVersion.VersionNumber", detailsHtml);
            Assert.DoesNotContain("v@v.VersionNumber", detailsHtml);
            Assert.Contains(">v1<", detailsHtml);

            // Revoke the share
            share.Status = PqHealthVault.Web.Models.ShareStatus.Revoked;
            share.RevokedAtUtc = DateTime.UtcNow;
            share.RecipientKeyRecord.IsActive = false;
            await db.SaveChangesAsync();
        }

        // 5. After revocation, Dashboard excludes the revoked share (0 accessible docs, 0 incoming shares)
        string dashAfter = await client.GetStringAsync("/");
        Assert.Matches("Accessible Docs</div>\\s*<div class=\"stat-value\">0</div>", dashAfter);
        Assert.Matches("Incoming Shares</div>\\s*<div class=\"stat-value\">0</div>", dashAfter);

        // 6. Direct URL access to Details & Download must be denied AND logged
        var deniedDetails = await client.GetAsync($"/Documents/Details/{docId}?versionId={versionId}");
        Assert.True(deniedDetails.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Redirect);

        var deniedDownload = await client.GetAsync($"/Documents/Download/{versionId}");
        Assert.Equal(HttpStatusCode.Forbidden, deniedDownload.StatusCode);

        // 7. Recipient's own Audit Logs page displays BOTH denied events without exposing document title
        string auditHtml = await client.GetStringAsync("/Audit");
        Assert.Contains("UNAUTHORIZED_ACCESS_DENIED", auditHtml);
        Assert.Contains("Denied document details view", auditHtml);
        Assert.Contains("Denied download of document", auditHtml);
        Assert.DoesNotContain(docTitle, auditHtml);
    }

    [Fact]
    public async Task OwnerDetailsPage_RendersActiveExpiredRevokedAndNoShareRecords_AndArchivedVersions()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = true
        });

        static string ExtractToken(string html)
        {
            var match = System.Text.RegularExpressions.Regex.Match(
                html,
                "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"");
            Assert.True(match.Success, "Could not find antiforgery token in page HTML.");
            return match.Groups[1].Value;
        }

        // Login as seeded Doctor (owner of Synthetic Cardiac Vitals Log — DEMO-PT-002)
        string loginHtml = await client.GetStringAsync("/Account/Login");
        var loginResp = await client.PostAsync("/Account/Login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["Input.Email"] = "doctor@pqhealth.local",
            ["Input.Password"] = "PqDemo!2026",
            ["__RequestVerificationToken"] = ExtractToken(loginHtml)
        }));
        Assert.Equal(HttpStatusCode.Redirect, loginResp.StatusCode);

        Guid docId;
        Guid v1Id;
        Guid v2Id;
        Guid shareId;
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<PqHealthVault.Web.Data.ApplicationDbContext>();
            var userMgr = scope.ServiceProvider.GetRequiredService<Microsoft.AspNetCore.Identity.UserManager<PqHealthVault.Web.Models.ApplicationUser>>();
            var docSvc = scope.ServiceProvider.GetRequiredService<PqHealthVault.Web.Services.IDocumentService>();
            var doctor = await userMgr.FindByEmailAsync("doctor@pqhealth.local");
            Assert.NotNull(doctor);

            var share = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(
                Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.Include(db.SharePermissions, s => s.RecipientKeyRecord),
                s => s.GrantedByUserId == doctor.Id && s.Status == PqHealthVault.Web.Models.ShareStatus.Active);

            docId = share.DocumentId;
            v1Id = share.DocumentVersionId;
            shareId = share.Id;

            // 1. Active share: owner Details page must return 200 (regression for missing Include(s => s.DocumentVersion))
            var activeResp = await client.GetAsync($"/Documents/Details/{docId}?versionId={v1Id}");
            Assert.Equal(HttpStatusCode.OK, activeResp.StatusCode);
            string activeHtml = await activeResp.Content.ReadAsStringAsync();
            Assert.Contains("v1", activeHtml);
            Assert.Contains("Active", activeHtml);
            Assert.Contains("Access (1)", activeHtml);

            // 2. Expired share renders cleanly with Expired status
            share.ExpiresAtUtc = DateTime.UtcNow.AddDays(-1);
            await db.SaveChangesAsync();

            var expiredResp = await client.GetAsync($"/Documents/Details/{docId}?versionId={v1Id}");
            Assert.Equal(HttpStatusCode.OK, expiredResp.StatusCode);
            string expiredHtml = await expiredResp.Content.ReadAsStringAsync();
            Assert.Contains("Expired", expiredHtml);
            Assert.Contains(">v1<", expiredHtml);

            // 3. Revoked share renders cleanly with Revoked status
            share.ExpiresAtUtc = null;
            share.Status = PqHealthVault.Web.Models.ShareStatus.Revoked;
            share.RevokedAtUtc = DateTime.UtcNow;
            share.RecipientKeyRecord.IsActive = false;
            await db.SaveChangesAsync();

            var revokedResp = await client.GetAsync($"/Documents/Details/{docId}?versionId={v1Id}");
            Assert.Equal(HttpStatusCode.OK, revokedResp.StatusCode);
            string revokedHtml = await revokedResp.Content.ReadAsStringAsync();
            Assert.Contains("Revoked", revokedHtml);
            Assert.Contains(">v1<", revokedHtml);

            // 4. Upload a new version (v1 becomes Archived, v2 becomes Current with NO shares)
            var v2Res = await docSvc.UploadNewVersionAsync(new PqHealthVault.Web.Services.UploadVersionRequest(
                docId, doctor.Id, "synthetic_vitals_v2.csv",
                System.Text.Encoding.UTF8.GetBytes("record_id,patient_code,notes\nSYN-004,DEMO-PT-002,v2 test"),
                "Updated synthetic vitals", "127.0.0.1", PqHealthVault.Web.Models.UserRoles.Doctor));
            Assert.True(v2Res.Success);
            v2Id = v2Res.VersionId!.Value;

            // Current version (no shares) renders 200 with empty state
            var v2Resp = await client.GetAsync($"/Documents/Details/{docId}?versionId={v2Id}");
            Assert.Equal(HttpStatusCode.OK, v2Resp.StatusCode);
            string v2Html = await v2Resp.Content.ReadAsStringAsync();
            Assert.Contains("Current version", v2Html);
            Assert.Contains(">v2<", v2Html);
            Assert.Contains("No recipients on v2", v2Html);

            // Archived version (v1 with revoked share) renders 200
            var v1ArchivedResp = await client.GetAsync($"/Documents/Details/{docId}?versionId={v1Id}");
            Assert.Equal(HttpStatusCode.OK, v1ArchivedResp.StatusCode);
            string v1ArchivedHtml = await v1ArchivedResp.Content.ReadAsStringAsync();
            Assert.Contains("Archived version", v1ArchivedHtml);
            Assert.Contains(">v1<", v1ArchivedHtml);
        }

        // Confirm Manage Access page also loads cleanly for the owner
        var manageResp = await client.GetAsync("/Documents/ManageAccess");
        Assert.Equal(HttpStatusCode.OK, manageResp.StatusCode);
        Assert.NotEqual(Guid.Empty, shareId);
    }

    [Fact]
    public async Task DetailsIntegrityStatus_PersistsFromAuditLogs_AndEnforcesFreshDownloadVerification()
    {
        using var client = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = true
        });

        static string ExtractToken(string html)
        {
            var match = System.Text.RegularExpressions.Regex.Match(
                html,
                "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"");
            Assert.True(match.Success, "Could not find antiforgery token in page HTML.");
            return match.Groups[1].Value;
        }

        // Login as seeded Doctor (owner)
        string loginHtml = await client.GetStringAsync("/Account/Login");
        var loginResp = await client.PostAsync("/Account/Login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["Input.Email"] = "doctor@pqhealth.local",
            ["Input.Password"] = "PqDemo!2026",
            ["__RequestVerificationToken"] = ExtractToken(loginHtml)
        }));
        Assert.Equal(HttpStatusCode.Redirect, loginResp.StatusCode);

        Guid docId;
        Guid v1Id;
        Guid v2Id;
        string v1BlobKey;
        byte[] originalV1Ciphertext;

        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<PqHealthVault.Web.Data.ApplicationDbContext>();
            var userMgr = scope.ServiceProvider.GetRequiredService<Microsoft.AspNetCore.Identity.UserManager<PqHealthVault.Web.Models.ApplicationUser>>();
            var docSvc = scope.ServiceProvider.GetRequiredService<PqHealthVault.Web.Services.IDocumentService>();
            var storage = scope.ServiceProvider.GetRequiredService<PqHealthVault.Web.Storage.IFileStorageService>();
            var doctor = await userMgr.FindByEmailAsync("doctor@pqhealth.local");
            Assert.NotNull(doctor);

            var doc = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.FirstAsync(
                Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.Include(db.Documents, d => d.Versions),
                d => d.OwnerId == doctor.Id);
            var v1 = doc.Versions.OrderBy(v => v.VersionNumber).First();
            docId = doc.Id;
            v1Id = v1.Id;
            v1BlobKey = v1.StorageBlobKey;
            originalV1Ciphertext = await storage.ReadEncryptedBlobAsync(v1BlobKey);

            // Upload v2 so we can test independent per-version status
            var v2Res = await docSvc.UploadNewVersionAsync(new PqHealthVault.Web.Services.UploadVersionRequest(
                docId, doctor.Id, "vitals_v2.csv",
                System.Text.Encoding.UTF8.GetBytes("record_id,notes\nSYN-99,v2 fresh"),
                "Version 2", "127.0.0.1", PqHealthVault.Web.Models.UserRoles.Doctor));
            Assert.True(v2Res.Success);
            v2Id = v2Res.VersionId!.Value;
        }

        // Initially never verified (gray)
        string initialV1 = await client.GetStringAsync($"/Documents/Details/{docId}?versionId={v1Id}");
        Assert.Contains("Integrity not yet verified", initialV1);
        Assert.DoesNotContain("is-valid", initialV1);

        // 1. Trigger Verify integrity on v1 -> valid (green)
        string token = ExtractToken(initialV1);
        var verifyResp = await client.PostAsync($"/Documents/Details/{docId}?handler=VerifySignature&versionId={v1Id}",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["__RequestVerificationToken"] = token }));
        Assert.Equal(HttpStatusCode.OK, verifyResp.StatusCode);
        string verifiedHtml = await verifyResp.Content.ReadAsStringAsync();
        Assert.Contains("Last verification successful", verifiedHtml);
        Assert.Contains("is-valid", verifiedHtml);
        Assert.Contains("ms", verifiedHtml);

        // 2. Refresh / reopen v1 -> green status persists from audit log
        string reopenedV1 = await client.GetStringAsync($"/Documents/Details/{docId}?versionId={v1Id}");
        Assert.Contains("Last verification successful", reopenedV1);
        Assert.Contains("integrity-strip is-valid", reopenedV1);
        Assert.Contains("On-demand verification", reopenedV1);

        // 5. v2 remains independently "never verified"
        string v2Html = await client.GetStringAsync($"/Documents/Details/{docId}?versionId={v2Id}");
        Assert.Contains("Integrity not yet verified", v2Html);
        Assert.DoesNotContain("integrity-strip is-valid", v2Html);

        // 8. Tamper isolated test blob AFTER valid verification -> download MUST still perform fresh check and reject (409)
        using (var scope = _factory.Services.CreateScope())
        {
            var storage = scope.ServiceProvider.GetRequiredService<PqHealthVault.Web.Storage.IFileStorageService>();
            byte[] tampered = originalV1Ciphertext.ToArray();
            tampered[0] ^= 0xFF;
            await storage.OverwriteBlobForTamperTestAsync(v1BlobKey, tampered);
        }

        var tamperedDl = await client.GetAsync($"/Documents/Download/{v1Id}");
        Assert.Equal(HttpStatusCode.Conflict, tamperedDl.StatusCode);

        // 3. Failed verification supersedes previous successful result on refresh (red)
        string afterTamperV1 = await client.GetStringAsync($"/Documents/Details/{docId}?versionId={v1Id}");
        Assert.Contains("Last integrity verification failed", afterTamperV1);
        Assert.Contains("integrity-strip is-invalid", afterTamperV1);

        // 4. Restore valid test artifact & re-verify -> returns to green and persists
        using (var scope = _factory.Services.CreateScope())
        {
            var storage = scope.ServiceProvider.GetRequiredService<PqHealthVault.Web.Storage.IFileStorageService>();
            await storage.OverwriteBlobForTamperTestAsync(v1BlobKey, originalV1Ciphertext);
        }

        var reverifyResp = await client.PostAsync($"/Documents/Details/{docId}?handler=VerifySignature&versionId={v1Id}",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["__RequestVerificationToken"] = ExtractToken(afterTamperV1) }));
        Assert.Equal(HttpStatusCode.OK, reverifyResp.StatusCode);
        string afterRestoreV1 = await client.GetStringAsync($"/Documents/Details/{docId}?versionId={v1Id}");
        Assert.Contains("Last verification successful", afterRestoreV1);
        Assert.Contains("integrity-strip is-valid", afterRestoreV1);

        // 9. Operational error (missing artifact file) is distinguished from invalid signature (amber, is-error)
        using (var scope = _factory.Services.CreateScope())
        {
            var storage = scope.ServiceProvider.GetRequiredService<PqHealthVault.Web.Storage.IFileStorageService>();
            await storage.DeleteBlobAsync(v1BlobKey);
        }

        var opErrVerify = await client.PostAsync($"/Documents/Details/{docId}?handler=VerifySignature&versionId={v1Id}",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["__RequestVerificationToken"] = ExtractToken(afterRestoreV1) }));
        Assert.Equal(HttpStatusCode.OK, opErrVerify.StatusCode);
        string opErrPage = await client.GetStringAsync($"/Documents/Details/{docId}?versionId={v1Id}");
        Assert.Contains("Last verification could not be completed", opErrPage);
        Assert.Contains("integrity-strip is-error", opErrPage);
        Assert.DoesNotContain("integrity-strip is-invalid", opErrPage);

        // Restore test blob cleanly
        using (var scope = _factory.Services.CreateScope())
        {
            var storage = scope.ServiceProvider.GetRequiredService<PqHealthVault.Web.Storage.IFileStorageService>();
            await storage.OverwriteBlobForTamperTestAsync(v1BlobKey, originalV1Ciphertext);
        }

        // 6. Authorized recipient sees their own independent status (and can verify v1, NOT unshared v2!)
        using var rcptClient = _factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = true
        });
        string rcptLoginHtml = await rcptClient.GetStringAsync("/Account/Login");
        var rcptLogin = await rcptClient.PostAsync("/Account/Login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["Input.Email"] = "recipient@pqhealth.local",
            ["Input.Password"] = "PqDemo!2026",
            ["__RequestVerificationToken"] = ExtractToken(rcptLoginHtml)
        }));
        Assert.Equal(HttpStatusCode.Redirect, rcptLogin.StatusCode);

        string rcptInitial = await rcptClient.GetStringAsync($"/Documents/Details/{docId}?versionId={v1Id}");
        Assert.Contains("Integrity not yet verified", rcptInitial);

        // Recipient downloads v1 (valid ML-DSA verified during download) -> persists as valid for recipient
        var rcptDl = await rcptClient.GetAsync($"/Documents/Download/{v1Id}");
        Assert.Equal(HttpStatusCode.OK, rcptDl.StatusCode);

        string rcptAfterDl = await rcptClient.GetStringAsync($"/Documents/Details/{docId}?versionId={v1Id}");
        Assert.Contains("Last verification successful", rcptAfterDl);
        Assert.Contains("integrity-strip is-valid", rcptAfterDl);
        Assert.Contains("Verified during download", rcptAfterDl);

        // 7. Unauthorized access to unshared v2 remains denied
        var unsharedV2 = await rcptClient.GetAsync($"/Documents/Details/{docId}?versionId={v2Id}");
        Assert.True(unsharedV2.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Redirect);
    }

    public void Dispose()
    {
        _factory.Dispose();
        try
        {
            if (Directory.Exists(_tempRoot))
                Directory.Delete(_tempRoot, recursive: true);
        }
        catch { /* ignore Windows handle release delay */ }
    }
}
