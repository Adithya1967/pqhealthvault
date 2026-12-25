namespace PqHealthVault.Web.Models;

public static class UserRoles
{
    public const string Administrator = "Administrator";
    public const string Doctor = "Doctor";
    public const string LabStaff = "LabStaff";
    public const string AuthorizedRecipient = "AuthorizedRecipient";

    public static readonly string[] All =
    [
        Administrator,
        Doctor,
        LabStaff,
        AuthorizedRecipient
    ];

    public static readonly string[] SelfAssignable =
    [
        Doctor,
        LabStaff,
        AuthorizedRecipient
    ];

    public static readonly string[] CanUpload =
    [
        Doctor,
        LabStaff
    ];

    public static string GetDisplayName(string? role) => role switch
    {
        Administrator => "Administrator",
        Doctor => "Doctor",
        LabStaff => "Lab Staff",
        AuthorizedRecipient => "Authorized Recipient",
        _ => role ?? "User"
    };
}

public enum CryptoKeyPurpose
{
    KeyEncapsulation = 1,
    DigitalSignature = 2
}

public enum ShareStatus
{
    Active = 1,
    Revoked = 2,
    Expired = 3
}

public enum AuditOutcome
{
    Success = 1,
    Denied = 2,
    Failed = 3
}

public static class AuditEventTypes
{
    public const string UserRegistered = "USER_REGISTERED";
    public const string LoginSucceeded = "LOGIN_SUCCEEDED";
    public const string LoginFailed = "LOGIN_FAILED";
    public const string Logout = "LOGOUT";
    public const string KeyPairGenerated = "KEY_PAIR_GENERATED";
    public const string DocumentUploaded = "DOCUMENT_UPLOADED";
    public const string DocumentVersionUploaded = "DOCUMENT_VERSION_UPLOADED";
    public const string DocumentShared = "DOCUMENT_SHARED";
    public const string ShareRevoked = "SHARE_REVOKED";
    public const string DocumentDownloaded = "DOCUMENT_DOWNLOADED";
    public const string SignatureVerified = "SIGNATURE_VERIFIED";
    public const string SignatureVerificationFailed = "SIGNATURE_VERIFICATION_FAILED";
    public const string DecryptionFailed = "DECRYPTION_FAILED";
    public const string UnauthorizedAccessDenied = "UNAUTHORIZED_ACCESS_DENIED";
    public const string ValidationRejected = "VALIDATION_REJECTED";
    public const string AdminUserUpdated = "ADMIN_USER_UPDATED";
    public const string BenchmarkExecuted = "BENCHMARK_EXECUTED";
}
