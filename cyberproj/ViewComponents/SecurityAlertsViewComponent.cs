using cyberproj.Data;
using cyberproj.Models;
using cyberproj.Security;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace cyberproj.ViewComponents;

/// <summary>
/// Moduł 3 (wariant 6): kanał alertu = powiadomienie w aplikacji.
/// Wyświetla licznik nieodczytanych alertów w pasku nawigacji oraz baner powiadomień na każdej stronie
/// dla uprawnionych użytkowników (Administrator / Audytor).
/// </summary>
public class SecurityAlertsViewComponent : ViewComponent
{
    private readonly AppDbContext _db;

    public SecurityAlertsViewComponent(AppDbContext db) => _db = db;

    public async Task<IViewComponentResult> InvokeAsync(string mode = "banner")
    {
        if (UserClaimsPrincipal == null || !UserClaimsPrincipal.Can(Permissions.AuditView))
            return Content(string.Empty);

        var unread = await _db.SecurityAlerts.AsNoTracking()
            .Where(a => !a.IsAcknowledged)
            .OrderByDescending(a => a.Id)
            .Take(5)
            .ToListAsync();

        var totalUnread = await _db.SecurityAlerts.AsNoTracking()
            .CountAsync(a => !a.IsAcknowledged);

        if (string.Equals(mode, "badge", StringComparison.OrdinalIgnoreCase))
            return View("Badge", totalUnread);

        ViewBag.TotalUnread = totalUnread;
        return View("Banner", unread);
    }
}
