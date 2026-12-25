using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PqHealthVault.Web.Models;
using PqHealthVault.Web.Services;

namespace PqHealthVault.Web.Pages.Performance;

public class IndexModel : PageModel
{
    private readonly IPerformanceService _perfService;
    private readonly UserManager<ApplicationUser> _userManager;

    public IndexModel(IPerformanceService perfService, UserManager<ApplicationUser> userManager)
    {
        _perfService = perfService;
        _userManager = userManager;
    }

    public IReadOnlyList<PerformanceSummaryRow> Summary { get; set; } = [];
    public BenchmarkRunSummary? LatestBenchmark { get; set; }

    public async Task OnGetAsync()
    {
        Summary = await _perfService.GetSummaryAsync();
    }

    public async Task<IActionResult> OnPostRunBenchmarkAsync()
    {
        var user = await _userManager.GetUserAsync(User);
        LatestBenchmark = await _perfService.RunSyntheticBenchmarkAsync(user?.Id);
        Summary = await _perfService.GetSummaryAsync();
        TempData["StatusMessage"] = $"Completed live synthetic PQC benchmark ({LatestBenchmark.OperationsRecorded} measurements in {LatestBenchmark.TotalDurationMs:F2} ms).";
        return Page();
    }
}
