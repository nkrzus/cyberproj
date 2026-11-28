using cyberproj.Data;
using cyberproj.Models;
using cyberproj.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace cyberproj.Controllers;

[Authorize(Policy = Permissions.AuditView)]
public class SecurityController : Controller
{
    private readonly AppDbContext _db;
    private readonly ThrottleService _throttle;

    public SecurityController(AppDbContext db, ThrottleService throttle)
    {
        _db = db;
        _throttle = throttle;
    }

    public async Task<IActionResult> Index()
    {
        var now = DateTime.UtcNow;
        var vm = new SecurityPageViewModel
        {
            Events = await _db.SecurityEvents.AsNoTracking().OrderByDescending(e => e.Id).Take(200).ToListAsync(),
            Locks = await _db.Throttles.AsNoTracking()
                .Where(t => t.LockoutUntilUtc != null && t.LockoutUntilUtc > now)
                .OrderBy(t => t.Key).ToListAsync()
        };
        return View(vm);
    }

    [HttpPost, Authorize(Policy = Permissions.SettingsManage)]
    public async Task<IActionResult> ClearLocks()
    {
        await _throttle.ClearAllAsync();
        TempData["Success"] = "Usunięto wszystkie blokady kont i adresów IP.";
        return RedirectToAction(nameof(Index));
    }
}
