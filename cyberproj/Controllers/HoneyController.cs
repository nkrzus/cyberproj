using cyberproj.Data;
using cyberproj.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace cyberproj.Controllers;

/// <summary>
/// Plik-wabik (honeyfile). Adres jest wpisany w robots.txt jako "zabroniony", więc zainteresują się nim tylko boty
/// i skanery. W środku jest fałszywa konfiguracja bazy z nazwą hosta będącą tokenem DNS z canarytokens.org:
/// kto spróbuje połączyć się z tym hostem, uruchomi alert e-mail.
/// </summary>
[AllowAnonymous]
public class HoneyController : Controller
{
    private readonly SecurityLog _log;
    private readonly CanaryService _canary;

    public HoneyController(SecurityLog log, CanaryService canary)
    {
        _log = log;
        _canary = canary;
    }

    [HttpGet("backup/db-credentials.txt")]
    [HttpGet(".env")]
    public async Task<IActionResult> Bait()
    {
        await _log.LogAsync(SecurityEventTypes.HoneyfileAccessed, null, HttpContext.ClientIp(),
            $"Pobrano plik-wabik {Request.Path}. User-Agent: {Request.Headers.UserAgent}");

        var host = string.IsNullOrWhiteSpace(_canary.DnsHost) ? "db-backup.internal.example" : _canary.DnsHost;
        var content =
            "# Kopia zapasowa konfiguracji bazy - NIE UDOSTEPNIAC\n" +
            $"DB_HOST={host}\n" +
            "DB_PORT=5432\n" +
            "DB_USER=backup_admin\n" +
            "DB_PASSWORD=Zima2026!Backup\n";
        return Content(content, "text/plain; charset=utf-8");
    }
}
