namespace PqHealthVault.Web.Services;

public sealed class FileValidationService : IFileValidationService
{
    private static readonly Dictionary<string, string> ExtensionToMime = new(StringComparer.OrdinalIgnoreCase)
    {
        [".pdf"] = "application/pdf",
        [".txt"] = "text/plain",
        [".csv"] = "text/csv",
        [".png"] = "image/png",
        [".jpg"] = "image/jpeg",
        [".jpeg"] = "image/jpeg",
        [".json"] = "application/json",
        [".xml"] = "application/xml"
    };

    private readonly long _maxFileSizeBytes;
    private readonly HashSet<string> _allowedExtensions;

    public FileValidationService(IConfiguration configuration)
    {
        _maxFileSizeBytes = configuration.GetValue<long>("Storage:MaxFileSizeBytes", 26_214_400);
        string[]? configured = configuration.GetSection("Storage:AllowedExtensions").Get<string[]>();
        _allowedExtensions = configured is { Length: > 0 }
            ? new HashSet<string>(configured.Select(e => e.StartsWith('.') ? e.ToLowerInvariant() : "." + e.ToLowerInvariant()), StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(ExtensionToMime.Keys, StringComparer.OrdinalIgnoreCase);
    }

    public FileValidationResult Validate(string originalFileName, ReadOnlySpan<byte> fileBytes)
    {
        if (string.IsNullOrWhiteSpace(originalFileName))
            return Fail("A file must be selected.");

        if (fileBytes.Length == 0)
            return Fail("The uploaded file is empty.");

        if (fileBytes.Length > _maxFileSizeBytes)
            return Fail($"File size exceeds the maximum allowed limit of {_maxFileSizeBytes / (1024 * 1024)} MB.");

        string rawBaseName = Path.GetFileName(originalFileName);
        if (string.IsNullOrWhiteSpace(rawBaseName))
            return Fail("Invalid file name.");

        string extension = Path.GetExtension(rawBaseName).ToLowerInvariant();
        if (string.IsNullOrEmpty(extension) || !_allowedExtensions.Contains(extension) || !ExtensionToMime.TryGetValue(extension, out string? mimeType))
            return Fail($"File type '{(string.IsNullOrEmpty(extension) ? "unknown" : extension)}' is not permitted. Allowed types: {string.Join(", ", _allowedExtensions.OrderBy(x => x))}.");

        // Lightweight magic-byte signature verification for binary formats
        if (extension == ".pdf" && !StartsWith(fileBytes, "%PDF-"u8))
            return Fail("The uploaded .pdf file failed PDF header validation.");

        if (extension == ".png" && !StartsWith(fileBytes, [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]))
            return Fail("The uploaded .png file failed PNG header validation.");

        if (extension is ".jpg" or ".jpeg" && !StartsWith(fileBytes, [0xFF, 0xD8, 0xFF]))
            return Fail("The uploaded JPEG file failed image header validation.");

        // Reject null bytes in text-based formats to avoid binary smuggling
        if (extension is ".txt" or ".csv" or ".json" or ".xml" && fileBytes.IndexOf((byte)0) >= 0)
            return Fail($"The uploaded {extension} file contains binary null bytes and was rejected.");

        // Sanitize display filename (never used as filesystem storage path!)
        string stem = Path.GetFileNameWithoutExtension(rawBaseName);
        char[] invalidChars = Path.GetInvalidFileNameChars();
        string cleanedStem = new string(stem
            .Where(c => !invalidChars.Contains(c) && !char.IsControl(c))
            .ToArray())
            .Trim();

        if (string.IsNullOrWhiteSpace(cleanedStem))
            cleanedStem = "healthcare_document";

        if (cleanedStem.Length > 120)
            cleanedStem = cleanedStem[..120];

        return new FileValidationResult(
            IsValid: true,
            ErrorMessage: null,
            SanitizedFileName: cleanedStem + extension,
            SafeExtension: extension,
            ContentType: mimeType);
    }

    private static bool StartsWith(ReadOnlySpan<byte> data, ReadOnlySpan<byte> prefix) =>
        data.Length >= prefix.Length && data[..prefix.Length].SequenceEqual(prefix);

    private static FileValidationResult Fail(string message) =>
        new(false, message, string.Empty, string.Empty, string.Empty);
}
