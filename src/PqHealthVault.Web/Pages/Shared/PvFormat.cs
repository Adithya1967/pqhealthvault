using PqHealthVault.Web.Models;

namespace PqHealthVault.Web.Pages.Shared;

public static class PvFormat
{
    public static string Bytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes:N0} B";
        double kb = bytes / 1024.0;
        if (kb < 1024) return $"{kb:F1} KB";
        double mb = kb / 1024.0;
        return $"{mb:F2} MB";
    }

    public static string Utc(DateTime dt, bool includeSeconds = false) =>
        includeSeconds
            ? dt.ToString("yyyy-MM-dd HH:mm:ss") + " UTC"
            : dt.ToString("yyyy-MM-dd HH:mm") + " UTC";

    public static string UtcDate(DateTime? dt) =>
        dt.HasValue ? dt.Value.ToString("yyyy-MM-dd") : "No expiry";

    public static string Initials(string? fullName, string? email = null)
    {
        string source = !string.IsNullOrWhiteSpace(fullName) ? fullName.Trim() : (email ?? "U");
        var parts = source.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2)
            return $"{char.ToUpperInvariant(parts[0][0])}{char.ToUpperInvariant(parts[^1][0])}";
        return source.Length >= 2
            ? source[..2].ToUpperInvariant()
            : source.ToUpperInvariant();
    }

    public static string EventName(string? eventType) => eventType switch
    {
        AuditEventTypes.UserRegistered => "User registered",
        AuditEventTypes.LoginSucceeded => "Sign-in succeeded",
        AuditEventTypes.LoginFailed => "Sign-in failed",
        AuditEventTypes.Logout => "Signed out",
        AuditEventTypes.KeyPairGenerated => "Cryptographic keys provisioned",
        AuditEventTypes.DocumentUploaded => "Document uploaded",
        AuditEventTypes.DocumentVersionUploaded => "New version uploaded",
        AuditEventTypes.DocumentShared => "Access granted",
        AuditEventTypes.ShareRevoked => "Access revoked",
        AuditEventTypes.DocumentDownloaded => "Document downloaded",
        AuditEventTypes.SignatureVerified => "Signature verified",
        AuditEventTypes.SignatureVerificationFailed => "Signature verification failed",
        AuditEventTypes.DecryptionFailed => "Decryption failed",
        AuditEventTypes.UnauthorizedAccessDenied => "Access denied",
        AuditEventTypes.ValidationRejected => "Upload rejected (validation)",
        AuditEventTypes.AdminUserUpdated => "User account updated",
        AuditEventTypes.BenchmarkExecuted => "Benchmark executed",
        _ => eventType ?? "Security event"
    };
}
