namespace PqHealthVault.Web.Models;

public sealed class AuditLog
{
    public long Id { get; set; }
    public string? UserId { get; set; }
    public string? UserEmail { get; set; }
    public string? UserRole { get; set; }

    public Guid? DocumentId { get; set; }
    public Guid? DocumentVersionId { get; set; }

    public string EventType { get; set; } = string.Empty;
    public AuditOutcome Outcome { get; set; } = AuditOutcome.Success;
    public string Details { get; set; } = string.Empty;
    public string? IpAddress { get; set; }
    public double? DurationMs { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
}

public sealed class PerformanceMetric
{
    public long Id { get; set; }
    public string OperationType { get; set; } = string.Empty;
    public string Algorithm { get; set; } = string.Empty;
    public Guid? DocumentId { get; set; }
    public Guid? DocumentVersionId { get; set; }
    public string? UserId { get; set; }

    public long InputSizeBytes { get; set; }
    public long OutputSizeBytes { get; set; }
    public long OverheadBytes { get; set; }
    public double ElapsedMs { get; set; }
    public long ElapsedMicroseconds { get; set; }
    public bool IsEndToEnd { get; set; }
    public string Outcome { get; set; } = "Success";
    public string? Notes { get; set; }
    public DateTime RecordedAtUtc { get; set; } = DateTime.UtcNow;
}
