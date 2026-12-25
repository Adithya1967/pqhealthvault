using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;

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
