using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Models;

namespace PqHealthVault.Web.Data;

public sealed class ApplicationDbContext : IdentityDbContext<ApplicationUser>
{
    public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
        : base(options)
    {
    }

    public DbSet<UserCryptoKey> UserCryptoKeys => Set<UserCryptoKey>();
    public DbSet<Document> Documents => Set<Document>();
    public DbSet<DocumentVersion> DocumentVersions => Set<DocumentVersion>();
    public DbSet<CryptoMetadata> CryptoMetadata => Set<CryptoMetadata>();
    public DbSet<RecipientKeyRecord> RecipientKeyRecords => Set<RecipientKeyRecord>();
    public DbSet<SharePermission> SharePermissions => Set<SharePermission>();
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();
    public DbSet<PerformanceMetric> PerformanceMetrics => Set<PerformanceMetric>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        builder.Entity<ApplicationUser>(e =>
        {
            e.Property(u => u.FullName).HasMaxLength(150).IsRequired();
            e.Property(u => u.Department).HasMaxLength(100).IsRequired();
        });

        builder.Entity<UserCryptoKey>(e =>
        {
            e.HasKey(k => k.Id);
            e.HasIndex(k => k.KeyId).IsUnique();
            e.HasIndex(k => new { k.UserId, k.Purpose, k.IsActive });
            e.Property(k => k.KeyId).HasMaxLength(64).IsRequired();
            e.Property(k => k.Algorithm).HasMaxLength(40).IsRequired();
            e.Property(k => k.PublicKeyFingerprint).HasMaxLength(32).IsRequired();
            e.Property(k => k.ProtectionAlgorithm).HasMaxLength(64).IsRequired();
            e.HasOne(k => k.User)
                .WithMany(u => u.CryptoKeys)
                .HasForeignKey(k => k.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<Document>(e =>
        {
            e.HasKey(d => d.Id);
            e.HasIndex(d => d.OwnerId);
            e.HasIndex(d => d.CreatedAtUtc);
            e.Property(d => d.Title).HasMaxLength(200).IsRequired();
            e.Property(d => d.Description).HasMaxLength(1000);
            e.Property(d => d.Category).HasMaxLength(80).IsRequired();
            e.HasOne(d => d.Owner)
                .WithMany(u => u.OwnedDocuments)
                .HasForeignKey(d => d.OwnerId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        builder.Entity<DocumentVersion>(e =>
        {
            e.HasKey(v => v.Id);
            e.HasIndex(v => new { v.DocumentId, v.VersionNumber }).IsUnique();
            e.HasIndex(v => v.StorageBlobKey).IsUnique();
            e.Property(v => v.OriginalFileName).HasMaxLength(260).IsRequired();
            e.Property(v => v.SafeFileExtension).HasMaxLength(20).IsRequired();
            e.Property(v => v.ContentType).HasMaxLength(120).IsRequired();
            e.Property(v => v.StorageBlobKey).HasMaxLength(120).IsRequired();
            e.Property(v => v.StorageProvider).HasMaxLength(64).IsRequired();
            e.Property(v => v.VersionNote).HasMaxLength(500);
            e.HasOne(v => v.Document)
                .WithMany(d => d.Versions)
                .HasForeignKey(v => v.DocumentId)
                .OnDelete(DeleteBehavior.Cascade);
            e.HasOne(v => v.UploadedByUser)
                .WithMany()
                .HasForeignKey(v => v.UploadedByUserId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        builder.Entity<CryptoMetadata>(e =>
        {
            e.HasKey(c => c.Id);
            e.HasIndex(c => c.DocumentVersionId).IsUnique();
            e.Property(c => c.AeadAlgorithm).HasMaxLength(40).IsRequired();
            e.Property(c => c.KemAlgorithm).HasMaxLength(40).IsRequired();
            e.Property(c => c.DsaAlgorithm).HasMaxLength(40).IsRequired();
            e.Property(c => c.KdfAlgorithm).HasMaxLength(40).IsRequired();
            e.Property(c => c.CanonicalVersion).HasMaxLength(32).IsRequired();
            e.Property(c => c.SignerKeyId).HasMaxLength(64).IsRequired();
            e.HasOne(c => c.DocumentVersion)
                .WithOne(v => v.CryptoMetadata)
                .HasForeignKey<CryptoMetadata>(c => c.DocumentVersionId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<RecipientKeyRecord>(e =>
        {
            e.HasKey(r => r.Id);
            e.HasIndex(r => new { r.DocumentVersionId, r.RecipientUserId, r.IsActive });
            e.Property(r => r.RecipientKemKeyId).HasMaxLength(64).IsRequired();
            e.Property(r => r.KemAlgorithm).HasMaxLength(40).IsRequired();
            e.Property(r => r.KdfAlgorithm).HasMaxLength(40).IsRequired();
            e.Property(r => r.HkdfInfoContext).HasMaxLength(260).IsRequired();
            e.Property(r => r.KeyWrapAlgorithm).HasMaxLength(40).IsRequired();
            e.HasOne(r => r.DocumentVersion)
                .WithMany(v => v.RecipientKeyRecords)
                .HasForeignKey(r => r.DocumentVersionId)
                .OnDelete(DeleteBehavior.Cascade);
            e.HasOne(r => r.RecipientUser)
                .WithMany()
                .HasForeignKey(r => r.RecipientUserId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        builder.Entity<SharePermission>(e =>
        {
            e.HasKey(s => s.Id);
            e.HasIndex(s => new { s.DocumentVersionId, s.RecipientUserId, s.Status });
            e.HasIndex(s => new { s.RecipientUserId, s.Status });
            e.Property(s => s.AccessLevel).HasMaxLength(40).IsRequired();
            e.Property(s => s.Notes).HasMaxLength(500);
            e.HasOne(s => s.Document)
                .WithMany(d => d.SharePermissions)
                .HasForeignKey(s => s.DocumentId)
                .OnDelete(DeleteBehavior.Cascade);
            e.HasOne(s => s.DocumentVersion)
                .WithMany(v => v.SharePermissions)
                .HasForeignKey(s => s.DocumentVersionId)
                .OnDelete(DeleteBehavior.Cascade);
            e.HasOne(s => s.RecipientKeyRecord)
                .WithOne()
                .HasForeignKey<SharePermission>(s => s.RecipientKeyRecordId)
                .OnDelete(DeleteBehavior.Restrict);
            e.HasOne(s => s.GrantedByUser)
                .WithMany()
                .HasForeignKey(s => s.GrantedByUserId)
                .OnDelete(DeleteBehavior.Restrict);
            e.HasOne(s => s.RecipientUser)
                .WithMany()
                .HasForeignKey(s => s.RecipientUserId)
                .OnDelete(DeleteBehavior.Restrict);
        });

        builder.Entity<AuditLog>(e =>
        {
            e.HasKey(a => a.Id);
            e.HasIndex(a => a.CreatedAtUtc);
            e.HasIndex(a => a.DocumentId);
            e.HasIndex(a => a.UserId);
            e.HasIndex(a => a.EventType);
            e.Property(a => a.EventType).HasMaxLength(80).IsRequired();
            e.Property(a => a.Details).HasMaxLength(1000).IsRequired();
            e.Property(a => a.UserEmail).HasMaxLength(256);
            e.Property(a => a.UserRole).HasMaxLength(80);
            e.Property(a => a.IpAddress).HasMaxLength(64);
        });

        builder.Entity<PerformanceMetric>(e =>
        {
            e.HasKey(p => p.Id);
            e.HasIndex(p => p.RecordedAtUtc);
            e.HasIndex(p => p.OperationType);
            e.Property(p => p.OperationType).HasMaxLength(64).IsRequired();
            e.Property(p => p.Algorithm).HasMaxLength(40).IsRequired();
            e.Property(p => p.Outcome).HasMaxLength(32).IsRequired();
            e.Property(p => p.Notes).HasMaxLength(300);
        });
    }
}
