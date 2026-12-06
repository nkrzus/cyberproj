using cyberproj.Data;
using cyberproj.Models;
using cyberproj.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace cyberproj.Controllers;

[Authorize(Policy = Permissions.SettingsManage)]
public class SettingsController : Controller
{
    private readonly AppDbContext _db;
    private readonly SecurityLog _log;
    public SettingsController(AppDbContext db, SecurityLog log)
    {
        _db = db;
        _log = log;
    }

    [HttpGet]
    public async Task<IActionResult> Index()
    {
        var s = await _db.GetSettingsAsync();
        return View(new SettingsViewModel
        {
            MinPasswordLength = s.MinPasswordLength,
            PassphrasePolicyEnabled = s.PassphrasePolicyEnabled,
            PasswordValidityDays = s.PasswordValidityDays,
            SessionIdleMinutes = s.SessionIdleMinutes,
            MaxFailedLogins = s.MaxFailedLogins,
            MaxFailedLoginsPerIp = s.MaxFailedLoginsPerIp
        });
    }

    [HttpPost]
    public async Task<IActionResult> Index(SettingsViewModel m)
    {
        if (!ModelState.IsValid) return View(m);
        var s = await _db.Settings.FirstAsync();

        var changes = new List<string>();
        if (s.MinPasswordLength != m.MinPasswordLength)
            changes.Add($"MinPasswordLength: {s.MinPasswordLength}->{m.MinPasswordLength}");
        if (s.PassphrasePolicyEnabled != m.PassphrasePolicyEnabled)
            changes.Add($"PassphrasePolicy: {s.PassphrasePolicyEnabled}->{m.PassphrasePolicyEnabled}");
        if (s.PasswordValidityDays != m.PasswordValidityDays)
            changes.Add($"PasswordValidityDays: {s.PasswordValidityDays}->{m.PasswordValidityDays}");
        if (s.SessionIdleMinutes != m.SessionIdleMinutes)
            changes.Add($"SessionIdleMinutes: {s.SessionIdleMinutes}->{m.SessionIdleMinutes}");
        if (s.MaxFailedLogins != m.MaxFailedLogins)
            changes.Add($"MaxFailedLogins: {s.MaxFailedLogins}->{m.MaxFailedLogins}");
        if (s.MaxFailedLoginsPerIp != m.MaxFailedLoginsPerIp)
            changes.Add($"MaxFailedLoginsPerIp: {s.MaxFailedLoginsPerIp}->{m.MaxFailedLoginsPerIp}");

        s.MinPasswordLength = m.MinPasswordLength;
        s.PassphrasePolicyEnabled = m.PassphrasePolicyEnabled;
        s.PasswordValidityDays = m.PasswordValidityDays;
        s.SessionIdleMinutes = m.SessionIdleMinutes;
        s.MaxFailedLogins = m.MaxFailedLogins;
        s.MaxFailedLoginsPerIp = m.MaxFailedLoginsPerIp;
        await _db.SaveChangesAsync();

        var desc = changes.Count > 0
            ? "Zmieniono ustawienia: " + string.Join(", ", changes)
            : "Zapisano ustawienia (bez zmian wartości).";
        await _log.LogAsync(SecurityEventTypes.SettingsChanged, User.Identity?.Name, HttpContext.ClientIp(),
            desc, SecurityEventResults.Success);

        TempData["Success"] = "Ustawienia zapisane.";
        return RedirectToAction(nameof(Index));
    }
}
