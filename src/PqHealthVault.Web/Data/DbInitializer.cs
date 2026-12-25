using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Models;
using PqHealthVault.Web.Services;

namespace PqHealthVault.Web.Data;

public static class DbInitializer
{
    public static async Task InitializeAsync(IServiceProvider services)
    {
        using var scope = services.CreateScope();
        var sp = scope.ServiceProvider;
        var db = sp.GetRequiredService<ApplicationDbContext>();
        var roleManager = sp.GetRequiredService<RoleManager<IdentityRole>>();
        var userManager = sp.GetRequiredService<UserManager<ApplicationUser>>();
        var keyMgmt = sp.GetRequiredService<IKeyManagementService>();
        var docService = sp.GetRequiredService<IDocumentService>();
        var sharingService = sp.GetRequiredService<ISharingService>();
        var config = sp.GetRequiredService<IConfiguration>();
        var logger = sp.GetRequiredService<ILoggerFactory>().CreateLogger("DbInitializer");

        // Ensure SQLite directory exists
        string? connStr = db.Database.GetConnectionString();
        if (connStr is not null && connStr.Contains("Data Source=", StringComparison.OrdinalIgnoreCase))
        {
            string source = connStr.Split(';', StringSplitOptions.RemoveEmptyEntries)
                .First(p => p.Trim().StartsWith("Data Source=", StringComparison.OrdinalIgnoreCase))
                .Split('=', 2)[1].Trim();
            string? dir = Path.GetDirectoryName(Path.GetFullPath(source));
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);
        }

        // Apply EF Core migrations automatically on startup
        if ((await db.Database.GetPendingMigrationsAsync()).Any())
        {
            await db.Database.MigrateAsync();
        }
        else if (!await db.Database.CanConnectAsync())
        {
            await db.Database.MigrateAsync();
        }

        // Seed mandatory roles
        foreach (string role in UserRoles.All)
        {
            if (!await roleManager.RoleExistsAsync(role))
                await roleManager.CreateAsync(new IdentityRole(role));
        }

        bool seedDemo = config.GetValue<bool>("Security:SeedDemoData", false);
        if (!seedDemo)
            return;

        // Development / academic demo accounts ONLY (explicitly opt-in via Security:SeedDemoData=true)
        string demoPassword = config["Security:DemoPassword"] ?? string.Empty;
        if (string.IsNullOrWhiteSpace(demoPassword))
            demoPassword = "PqDemo!2026"; // Documented synthetic local demo password; override in env/config

        var admin = await EnsureDemoUserAsync(userManager, keyMgmt, "admin@pqhealth.local", "Dr. System Administrator", "Hospital IT Security", UserRoles.Administrator, demoPassword, logger);
        var doctor = await EnsureDemoUserAsync(userManager, keyMgmt, "doctor@pqhealth.local", "Dr. Kavya Nair", "Cardiology", UserRoles.Doctor, demoPassword, logger);
        var lab = await EnsureDemoUserAsync(userManager, keyMgmt, "lab@pqhealth.local", "Arun Prakash", "Clinical Diagnostics Lab", UserRoles.LabStaff, demoPassword, logger);
        var recipient = await EnsureDemoUserAsync(userManager, keyMgmt, "recipient@pqhealth.local", "Meera Iyer", "External Referral Care", UserRoles.AuthorizedRecipient, demoPassword, logger);

        // Seed 2 synthetic healthcare documents using the genuine PQC encryption pipeline if DB has no documents yet
        if (!await db.Documents.AnyAsync())
        {
            byte[] cbcReport = Encoding.UTF8.GetBytes("""
                SYNTHETIC DEMONSTRATION RECORD - NOT REAL PATIENT DATA
                Institution: Saveetha Teaching Demo Hospital (Synthetic)
                Report: Complete Blood Count (CBC) - Panel 2026-A
                Patient Code: DEMO-PT-001
                Hemoglobin: 13.8 g/dL (Normal)
                WBC: 6.4 x10^3/uL (Normal)
                Platelets: 245 x10^3/uL (Normal)
                Summary: Routine synthetic diagnostic report protected with AES-256-GCM, ML-KEM-768, and ML-DSA-65.
                """);

            var doc1 = await docService.UploadNewDocumentAsync(new UploadDocumentRequest(
                OwnerUserId: lab.Id,
                Title: "Synthetic CBC Lab Report - DEMO-PT-001",
                Description: "Synthetic hematology panel demonstrating ML-KEM-768 key encapsulation and ML-DSA-65 signing.",
                Category: "Laboratory Result",
                OriginalFileName: "synthetic_cbc_demo_pt001.txt",
                FileBytes: cbcReport,
                VersionNote: "Initial synthetic diagnostic release",
                IpAddress: "127.0.0.1",
                UserRole: UserRoles.LabStaff));

            if (doc1.Success && doc1.VersionId.HasValue)
            {
                await sharingService.ShareVersionAsync(
                    doc1.VersionId.Value, lab.Id, doctor.Id,
                    "Cardiology review copy (synthetic demo)",
                    DateTime.UtcNow.AddDays(30), "127.0.0.1", UserRoles.LabStaff);
            }

            byte[] vitalsCsv = Encoding.UTF8.GetBytes("""
                record_id,patient_code,recorded_utc,heart_rate_bpm,bp_mmhg,spo2_pct,notes
                SYN-001,DEMO-PT-002,2026-12-20T08:00:00Z,72,118/76,98,Synthetic baseline reading
                SYN-002,DEMO-PT-002,2026-12-21T08:00:00Z,74,120/78,99,Synthetic follow-up reading
                SYN-003,DEMO-PT-002,2026-12-22T08:00:00Z,70,116/74,99,Synthetic stable reading
                """);

            var doc2 = await docService.UploadNewDocumentAsync(new UploadDocumentRequest(
                OwnerUserId: doctor.Id,
                Title: "Synthetic Cardiac Vitals Log - DEMO-PT-002",
                Description: "Synthetic CSV vitals summary shared with an authorized referral recipient.",
                Category: "Discharge Summary",
                OriginalFileName: "synthetic_vitals_demo_pt002.csv",
                FileBytes: vitalsCsv,
                VersionNote: "Initial cardiology summary",
                IpAddress: "127.0.0.1",
                UserRole: UserRoles.Doctor));

            if (doc2.Success && doc2.VersionId.HasValue)
            {
                await sharingService.ShareVersionAsync(
                    doc2.VersionId.Value, doctor.Id, recipient.Id,
                    "Shared for authorized referral consultation (synthetic)",
                    DateTime.UtcNow.AddDays(14), "127.0.0.1", UserRoles.Doctor);
            }

            logger.LogInformation("Seeded 4 synthetic demo accounts and 2 PQC-encrypted sample documents.");
        }
    }

    private static async Task<ApplicationUser> EnsureDemoUserAsync(
        UserManager<ApplicationUser> userManager,
        IKeyManagementService keyMgmt,
        string email,
        string fullName,
        string department,
        string role,
        string password,
        ILogger logger)
    {
        var user = await userManager.FindByEmailAsync(email);
        if (user is null)
        {
            user = new ApplicationUser
            {
                UserName = email,
                Email = email,
                EmailConfirmed = true,
                FullName = fullName,
                Department = department,
                IsActive = true,
                CreatedAtUtc = DateTime.UtcNow
            };
            var result = await userManager.CreateAsync(user, password);
            if (!result.Succeeded)
            {
                string errs = string.Join("; ", result.Errors.Select(e => e.Description));
                throw new InvalidOperationException($"Failed to seed demo user {email}: {errs}");
            }
            logger.LogInformation("Created synthetic demo user {Email} with role {Role}.", email, role);
        }

        if (!await userManager.IsInRoleAsync(user, role))
            await userManager.AddToRoleAsync(user, role);

        await keyMgmt.EnsureUserKeysAsync(user.Id);
        return user;
    }
}
