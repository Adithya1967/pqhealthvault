using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using PqHealthVault.Web.Cryptography;
using PqHealthVault.Web.Data;
using PqHealthVault.Web.Models;
using PqHealthVault.Web.Services;
using PqHealthVault.Web.Storage;

var builder = WebApplication.CreateBuilder(args);

// Configure SQLite database (relative paths resolved safely against ContentRootPath)
string rawConnStr = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? "Data Source=App_Data/db/pqhealthvault.db";
string resolvedConnStr = ResolveSqliteConnectionString(rawConnStr, builder.Environment.ContentRootPath);

builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlite(resolvedConnStr));

// Configure persistent ASP.NET Core Data Protection keys outside wwwroot
string dpKeysConfig = builder.Configuration["Security:DataProtectionKeysPath"] ?? "App_Data/dataprotection";
string dpKeysDir = Path.IsPathRooted(dpKeysConfig)
    ? dpKeysConfig
    : Path.Combine(builder.Environment.ContentRootPath, dpKeysConfig);
Directory.CreateDirectory(dpKeysDir);

builder.Services.AddDataProtection()
    .SetApplicationName("PqHealthVault")
    .PersistKeysToFileSystem(new DirectoryInfo(dpKeysDir));

// Configure ASP.NET Core Identity with strong password policy & lockout
builder.Services.AddIdentity<ApplicationUser, IdentityRole>(options =>
{
    options.SignIn.RequireConfirmedAccount = false;
    options.User.RequireUniqueEmail = true;

    options.Password.RequiredLength = 8;
    options.Password.RequireDigit = true;
    options.Password.RequireLowercase = true;
    options.Password.RequireUppercase = true;
    options.Password.RequireNonAlphanumeric = true;

    options.Lockout.AllowedForNewUsers = true;
    options.Lockout.MaxFailedAccessAttempts = 5;
    options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(10);
})
.AddEntityFrameworkStores<ApplicationDbContext>()
.AddDefaultTokenProviders();

builder.Services.ConfigureApplicationCookie(options =>
{
    options.LoginPath = "/Account/Login";
    options.LogoutPath = "/Account/Logout";
    options.AccessDeniedPath = "/Account/AccessDenied";
    options.ExpireTimeSpan = TimeSpan.FromHours(8);
    options.SlidingExpiration = true;
    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Lax;
    options.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
    options.Cookie.Name = ".PqHealthVault.Auth";
    options.Events = new CookieAuthenticationEvents
    {
        OnValidatePrincipal = async context =>
        {
            var userManager = context.HttpContext.RequestServices.GetRequiredService<UserManager<ApplicationUser>>();
            var user = await userManager.GetUserAsync(context.Principal!);
            if (user is null || !user.IsActive)
            {
                context.RejectPrincipal();
            }
        }
    };
});

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("RequireAdmin", policy => policy.RequireRole(UserRoles.Administrator));
    options.AddPolicy("CanUpload", policy => policy.RequireRole(UserRoles.Doctor, UserRoles.LabStaff));
});

// Razor Pages with global CSRF auto-validation
builder.Services.AddRazorPages(options =>
{
    options.Conventions.AuthorizeFolder("/Documents");
    options.Conventions.AuthorizeFolder("/Audit");
    options.Conventions.AuthorizeFolder("/Performance");
    options.Conventions.AuthorizeFolder("/Admin", "RequireAdmin");
    options.Conventions.AuthorizePage("/Index");
    options.Conventions.AuthorizePage("/Account/Manage");
    options.Conventions.ConfigureFilter(new AutoValidateAntiforgeryTokenAttribute());
});

// Cryptographic layer (singleton stateless primitives + persistent master-key protector)
builder.Services.AddSingleton<IAesGcmService, AesGcmService>();
builder.Services.AddSingleton<IMlKemService, MlKemService>();
builder.Services.AddSingleton<IMlDsaService, MlDsaService>();
builder.Services.AddSingleton<IHkdfService, HkdfService>();
builder.Services.AddSingleton<IKeyWrappingService, KeyWrappingService>();
builder.Services.AddSingleton<IPrivateKeyProtector, LocalMasterKeyPrivateKeyProtector>();

// Storage layer (swappable for object storage later)
builder.Services.AddSingleton<IFileStorageService, LocalEncryptedFileStorageService>();

// Application layer services
builder.Services.AddSingleton<IFileValidationService, FileValidationService>();
builder.Services.AddScoped<IAuditService, AuditService>();
builder.Services.AddScoped<IPerformanceService, PerformanceService>();
builder.Services.AddScoped<IKeyManagementService, KeyManagementService>();
builder.Services.AddScoped<IDocumentService, DocumentService>();
builder.Services.AddScoped<ISharingService, SharingService>();

var app = builder.Build();

// Initialize database, apply migrations, seed roles (and optional synthetic demo data)
await DbInitializer.InitializeAsync(app.Services);

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    app.UseHsts();
}

// Security headers middleware
app.Use(async (context, next) =>
{
    context.Response.Headers.TryAdd("X-Content-Type-Options", "nosniff");
    context.Response.Headers.TryAdd("X-Frame-Options", "DENY");
    context.Response.Headers.TryAdd("Referrer-Policy", "strict-origin-when-cross-origin");
    context.Response.Headers.TryAdd("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    await next();
});

app.UseStaticFiles();
app.UseRouting();

app.UseAuthentication();
app.UseAuthorization();

app.MapRazorPages();

// Lightweight health check endpoint for Docker/Render/Railway readiness probes
app.MapGet("/health", () => Results.Ok(new
{
    status = "healthy",
    service = "PqHealthVault",
    pqc = new { kem = CryptographicConstants.KemAlgorithm, dsa = CryptographicConstants.DsaAlgorithm, aead = CryptographicConstants.AeadAlgorithm }
}));

app.Run();

static string ResolveSqliteConnectionString(string connectionString, string contentRoot)
{
    var parts = connectionString.Split(';', StringSplitOptions.RemoveEmptyEntries);
    for (int i = 0; i < parts.Length; i++)
    {
        string trimmed = parts[i].Trim();
        if (trimmed.StartsWith("Data Source=", StringComparison.OrdinalIgnoreCase))
        {
            string value = trimmed["Data Source=".Length..].Trim();
            if (!string.Equals(value, ":memory:", StringComparison.OrdinalIgnoreCase) && !Path.IsPathRooted(value))
            {
                string absolute = Path.GetFullPath(Path.Combine(contentRoot, value));
                string? dir = Path.GetDirectoryName(absolute);
                if (!string.IsNullOrEmpty(dir))
                    Directory.CreateDirectory(dir);
                parts[i] = $"Data Source={absolute}";
            }
        }
    }
    return string.Join(';', parts);
}

// Exposed for WebApplicationFactory integration testing
public partial class Program { }
