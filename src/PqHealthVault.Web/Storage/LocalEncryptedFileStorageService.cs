using System.Text.RegularExpressions;

namespace PqHealthVault.Web.Storage;

public sealed partial class LocalEncryptedFileStorageService : IFileStorageService
{
    private readonly string _rootDirectory;
    private readonly ILogger<LocalEncryptedFileStorageService> _logger;

    public string ProviderName => "LocalProtectedFileStorage";

    [GeneratedRegex(@"^[a-f0-9]{2}/[a-f0-9]{32}_[a-f0-9]{32}\.enc$", RegexOptions.Compiled | RegexOptions.CultureInvariant)]
    private static partial Regex SafeBlobKeyRegex();

    public LocalEncryptedFileStorageService(
        IConfiguration configuration,
        IHostEnvironment environment,
        ILogger<LocalEncryptedFileStorageService> logger)
    {
        string configuredPath = configuration["Storage:EncryptedFilesPath"] ?? "App_Data/encrypted";
        string combined = Path.IsPathRooted(configuredPath)
            ? configuredPath
            : Path.Combine(environment.ContentRootPath, configuredPath);

        _rootDirectory = Path.GetFullPath(combined);
        _logger = logger;

        // Defense-in-depth: refuse to store encrypted medical files under wwwroot
        string webRoot = Path.GetFullPath(Path.Combine(environment.ContentRootPath, "wwwroot"));
        if (_rootDirectory.StartsWith(webRoot, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Encrypted storage path must be located outside wwwroot.");
        }

        Directory.CreateDirectory(_rootDirectory);
    }

    public async Task<string> SaveEncryptedBlobAsync(Guid documentId, Guid versionId, byte[] ciphertext, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ciphertext);

        string docHex = documentId.ToString("N");
        string verHex = versionId.ToString("N");
        string shard = docHex[..2];
        string blobKey = $"{shard}/{docHex}_{verHex}.enc";

        string fullPath = ResolveSafePath(blobKey);
        string dir = Path.GetDirectoryName(fullPath)!;
        Directory.CreateDirectory(dir);

        string tempPath = fullPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            await File.WriteAllBytesAsync(tempPath, ciphertext, cancellationToken);
            File.Move(tempPath, fullPath, overwrite: false);
        }
        catch
        {
            if (File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { /* ignore cleanup error */ }
            }
            throw;
        }

        _logger.LogInformation("Stored encrypted blob ({ByteCount} bytes) for document {DocumentId} version {VersionId}.", ciphertext.Length, documentId, versionId);
        return blobKey;
    }

    public async Task<byte[]> ReadEncryptedBlobAsync(string storageBlobKey, CancellationToken cancellationToken = default)
    {
        string fullPath = ResolveSafePath(storageBlobKey);
        if (!File.Exists(fullPath))
            throw new FileNotFoundException("Encrypted document object was not found in storage.", storageBlobKey);

        return await File.ReadAllBytesAsync(fullPath, cancellationToken);
    }

    public Task<bool> ExistsAsync(string storageBlobKey, CancellationToken cancellationToken = default)
    {
        try
        {
            string fullPath = ResolveSafePath(storageBlobKey);
            return Task.FromResult(File.Exists(fullPath));
        }
        catch
        {
            return Task.FromResult(false);
        }
    }

    public Task DeleteBlobAsync(string storageBlobKey, CancellationToken cancellationToken = default)
    {
        string fullPath = ResolveSafePath(storageBlobKey);
        if (File.Exists(fullPath))
            File.Delete(fullPath);

        return Task.CompletedTask;
    }

    public async Task OverwriteBlobForTamperTestAsync(string storageBlobKey, byte[] tamperedBytes, CancellationToken cancellationToken = default)
    {
        string fullPath = ResolveSafePath(storageBlobKey);
        await File.WriteAllBytesAsync(fullPath, tamperedBytes, cancellationToken);
    }

    private string ResolveSafePath(string storageBlobKey)
    {
        if (string.IsNullOrWhiteSpace(storageBlobKey) || !SafeBlobKeyRegex().IsMatch(storageBlobKey))
            throw new ArgumentException("Invalid storage blob identifier.", nameof(storageBlobKey));

        string relative = storageBlobKey.Replace('/', Path.DirectorySeparatorChar);
        string candidate = Path.GetFullPath(Path.Combine(_rootDirectory, relative));
        string rootWithSeparator = _rootDirectory.EndsWith(Path.DirectorySeparatorChar)
            ? _rootDirectory
            : _rootDirectory + Path.DirectorySeparatorChar;

        if (!candidate.StartsWith(rootWithSeparator, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Path traversal attempt detected.");

        return candidate;
    }
}
