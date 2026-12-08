using System.Globalization;
using System.Text;
using cyberproj.Data;
using cyberproj.Models;
using cyberproj.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace cyberproj.Controllers;

/// <summary>
/// Panel zdarzeń bezpieczeństwa (Moduł 3, wariant 6):
/// - przeglądarka logów z pliku tekstowego z filtrowaniem i eksportem (tylko odczyt),
/// - weryfikacja integralności łańcucha MD5,
/// - powiadomienia o alertach bezpieczeństwa i aktywne blokady.
/// Aplikacja celowo nie udostępnia żadnych operacji edycji ani usuwania wpisów dziennika.
/// </summary>
[Authorize(Policy = Permissions.AuditView)]
public class SecurityController : Controller
{
    private readonly AppDbContext _db;
    private readonly ThrottleService _throttle;
    private readonly SecurityAuditFileStore _store;
    private readonly SecurityLog _log;

    public SecurityController(
        AppDbContext db,
        ThrottleService throttle,
        SecurityAuditFileStore store,
        SecurityLog log)
    {
        _db = db;
        _throttle = throttle;
        _store = store;
        _log = log;
    }

    [HttpGet]
    public async Task<IActionResult> Index(
        string? user,
        string? from,
        string? to,
        string? actionType,
        string? result)
    {
        var vm = await BuildViewModelAsync(user, from, to, actionType, result, verification: null);
        return View(vm);
    }

    [HttpPost]
    public async Task<IActionResult> Verify(
        string? user,
        string? from,
        string? to,
        string? actionType,
        string? result)
    {
        // Weryfikacja zawsze przed dopisaniem wpisu o samej weryfikacji.
        var verification = await _store.VerifyIntegrityAsync();

        var details = verification.IsIntact
            ? $"Weryfikacja integralności dziennika zakończona pomyślnie (sprawdzono {verification.TotalEntries} wpisów, łańcuch MD5 poprawny)."
            : $"WYKRYTO INGERENCJĘ w dzienniku podczas weryfikacji ({verification.PrimaryIssueCount} źródłowych naruszeń, {verification.CascadeIssueCount} przerwań łańcucha w {verification.TotalEntries} wpisach). Pierwszy naruszony wiersz: {verification.Issues.First().LineNumber}.";

        await _log.LogAsync(
            SecurityEventTypes.AuditLogVerified,
            User.Identity?.Name,
            HttpContext.ClientIp(),
            details,
            verification.IsIntact ? SecurityEventResults.Success : SecurityEventResults.Failure);

        var vm = await BuildViewModelAsync(user, from, to, actionType, result, verification);
        return View("Index", vm);
    }

    [HttpGet]
    public async Task<IActionResult> Export(
        string format = "txt",
        string? user = null,
        string? from = null,
        string? to = null,
        string? actionType = null,
        string? result = null)
    {
        var filter = ParseFilter(user, from, to, actionType, result);
        bool hasFilters = !string.IsNullOrWhiteSpace(user) || !string.IsNullOrWhiteSpace(from) ||
                          !string.IsNullOrWhiteSpace(to) || !string.IsNullOrWhiteSpace(actionType) ||
                          !string.IsNullOrWhiteSpace(result);

        var entries = await _store.QueryAsync(filter, newestFirst: false);

        var fmt = string.Equals(format, "csv", StringComparison.OrdinalIgnoreCase) ? "csv" : "txt";
        var filterSummary = hasFilters
            ? $"użytkownik={user ?? "*"}, od={from ?? "*"}, do={to ?? "*"}, akcja={actionType ?? "*"}, wynik={result ?? "*"}"
            : "brak (cały dziennik)";

        await _log.LogAsync(
            SecurityEventTypes.AuditLogExported,
            User.Identity?.Name,
            HttpContext.ClientIp(),
            $"Wyeksportowano {entries.Count} wpisów dziennika do formatu {fmt.ToUpperInvariant()} (filtry: {filterSummary}).",
            SecurityEventResults.Success);

        var stamp = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);

        if (fmt == "csv")
        {
            var sb = new StringBuilder();
            sb.AppendLine("Nr,CzasUTC,Uzytkownik,AdresIP,Akcja,Wynik,Opis,SkrotMD5");
            foreach (var e in entries)
            {
                var ts = e.IsMalformed ? "" : e.TimestampUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
                sb.AppendLine(string.Join(",",
                    e.Seq.ToString(CultureInfo.InvariantCulture),
                    CsvCell(ts),
                    CsvCell(e.User),
                    CsvCell(e.IpAddress),
                    CsvCell(e.Action),
                    CsvCell(e.Result),
                    CsvCell(e.Details),
                    CsvCell(e.Hash)));
            }
            var bytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: true).GetBytes(sb.ToString());
            return File(bytes, "text/csv; charset=utf-8", $"security-log-{stamp}Z.csv");
        }
        else
        {
            var sb = new StringBuilder();
            if (hasFilters)
            {
                sb.AppendLine($"# Eksport filtrowanego dziennika zdarzeń ({DateTime.UtcNow:yyyy-MM-ddTHH:mm:ssZ})");
                sb.AppendLine($"# Filtry: {filterSummary}");
                sb.AppendLine($"# Liczba wpisów: {entries.Count}");
            }
            foreach (var e in entries)
                sb.AppendLine(e.RawLine);

            var bytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(sb.ToString());
            return File(bytes, "text/plain; charset=utf-8", $"security-log-{stamp}Z.txt");
        }
    }

    [HttpPost, Authorize(Policy = Permissions.SettingsManage)]
    public async Task<IActionResult> AcknowledgeAlert(int id, string? returnUrl = null)
    {
        var alert = await _db.SecurityAlerts.FirstOrDefaultAsync(a => a.Id == id);
        if (alert != null && !alert.IsAcknowledged)
        {
            alert.IsAcknowledged = true;
            alert.AcknowledgedBy = User.Identity?.Name;
            alert.AcknowledgedAtUtc = DateTime.UtcNow;
            await _db.SaveChangesAsync();

            await _log.LogAsync(
                SecurityEventTypes.AlertAcknowledged,
                User.Identity?.Name,
                HttpContext.ClientIp(),
                $"Potwierdzono odczyt alertu #{alert.Id} [{alert.RuleCode}] ({alert.Title}).",
                SecurityEventResults.Success);
        }

        if (!string.IsNullOrWhiteSpace(returnUrl) && Url.IsLocalUrl(returnUrl))
            return Redirect(returnUrl);
        return RedirectToAction(nameof(Index));
    }

    [HttpPost, Authorize(Policy = Permissions.SettingsManage)]
    public async Task<IActionResult> AcknowledgeAllAlerts(string? returnUrl = null)
    {
        var unread = await _db.SecurityAlerts.Where(a => !a.IsAcknowledged).ToListAsync();
        if (unread.Count > 0)
        {
            var now = DateTime.UtcNow;
            var actor = User.Identity?.Name;
            foreach (var a in unread)
            {
                a.IsAcknowledged = true;
                a.AcknowledgedBy = actor;
                a.AcknowledgedAtUtc = now;
            }
            await _db.SaveChangesAsync();

            await _log.LogAsync(
                SecurityEventTypes.AlertAcknowledged,
                actor,
                HttpContext.ClientIp(),
                $"Potwierdzono odczyt wszystkich nieprzeczytanych alertów ({unread.Count}).",
                SecurityEventResults.Success);
            TempData["Success"] = $"Oznaczono {unread.Count} alertów jako odczytane.";
        }

        if (!string.IsNullOrWhiteSpace(returnUrl) && Url.IsLocalUrl(returnUrl))
            return Redirect(returnUrl);
        return RedirectToAction(nameof(Index));
    }

    [HttpPost, Authorize(Policy = Permissions.SettingsManage)]
    public async Task<IActionResult> ClearLocks()
    {
        await _throttle.ClearAllAsync();
        await _log.LogAsync(
            SecurityEventTypes.LocksCleared,
            User.Identity?.Name,
            HttpContext.ClientIp(),
            "Administrator usunął wszystkie aktywne blokady czasowe kont i adresów IP.",
            SecurityEventResults.Success);
        TempData["Success"] = "Usunięto wszystkie blokady kont i adresów IP.";
        return RedirectToAction(nameof(Index));
    }

    private async Task<SecurityPageViewModel> BuildViewModelAsync(
        string? user,
        string? from,
        string? to,
        string? actionType,
        string? result,
        IntegrityVerificationResult? verification)
    {
        var filter = ParseFilter(user, from, to, actionType, result);
        var matching = await _store.QueryAsync(filter, newestFirst: true);
        var now = DateTime.UtcNow;

        var alerts = await _db.SecurityAlerts.AsNoTracking()
            .OrderBy(a => a.IsAcknowledged)
            .ThenByDescending(a => a.Id)
            .Take(50)
            .ToListAsync();

        var unreadCount = await _db.SecurityAlerts.AsNoTracking().CountAsync(a => !a.IsAcknowledged);

        return new SecurityPageViewModel
        {
            Events = matching.Take(500).ToList(),
            TotalMatchingCount = matching.Count,
            Locks = await _db.Throttles.AsNoTracking()
                .Where(t => t.LockoutUntilUtc != null && t.LockoutUntilUtc > now)
                .OrderBy(t => t.Key)
                .ToListAsync(),
            Alerts = alerts,
            UnacknowledgedAlertCount = unreadCount,
            Verification = verification,
            LogFilePath = _store.DisplayPath,
            FilterUser = user,
            FilterFrom = from,
            FilterTo = to,
            FilterAction = actionType,
            FilterResult = result
        };
    }

    private static SecurityLogFilter ParseFilter(string? user, string? from, string? to, string? actionType, string? result)
    {
        DateTime? fromUtc = null;
        DateTime? toUtc = null;

        if (DateTime.TryParseExact(from, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var f))
            fromUtc = DateTime.SpecifyKind(f.Date, DateTimeKind.Utc);

        if (DateTime.TryParseExact(to, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t))
            toUtc = DateTime.SpecifyKind(t.Date.AddDays(1).AddTicks(-1), DateTimeKind.Utc);

        return new SecurityLogFilter
        {
            User = user,
            FromUtc = fromUtc,
            ToUtc = toUtc,
            Action = actionType,
            Result = result
        };
    }

    private static string CsvCell(string? value)
    {
        var s = value ?? "";
        // Ochrona przed CSV Formula Injection w arkuszach kalkulacyjnych
        if (s.Length > 0 && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@'))
            s = "'" + s;
        return "\"" + s.Replace("\"", "\"\"") + "\"";
    }
}
