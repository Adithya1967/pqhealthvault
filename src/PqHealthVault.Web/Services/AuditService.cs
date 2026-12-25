using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;

namespace PqHealthVault.Web.Services;

public sealed class AuditService : IAuditService
{
    private readonly ApplicationDbContext _db;
    private readonly ILogger<AuditService> _logger;

    public AuditService(ApplicationDbContext db, ILogger<AuditService> logger)
    {
        _db = db;
        _logger = logger;
    }

    public async Task LogAsync(
        string eventType,
        AuditOutcome outcome,
        string details,
        string? userId = null,
        string? userEmail = null,
        string? userRole = null,
        Guid? documentId = null,
        Guid? documentVersionId = null,
        string? ipAddress = null,
        double? durationMs = null,
        CancellationToken cancellationToken = default)
    {
        try
        {
            string safeDetails = details.Length > 980 ? details[..980] : details;

            var entry = new AuditLog
            {
                EventType = eventType,
                Outcome = outcome,
                Details = safeDetails,
                UserId = userId,
                UserEmail = userEmail,
                UserRole = userRole,
                DocumentId = documentId,
                DocumentVersionId = documentVersionId,
                IpAddress = ipAddress,
                DurationMs = durationMs,
                CreatedAtUtc = DateTime.UtcNow
            };

            _db.AuditLogs.Add(entry);
            await _db.SaveChangesAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            // Audit failure must never leak secrets or crash error-response handling
            _logger.LogError(ex, "Failed to persist audit event {EventType}.", eventType);
        }
    }
}
