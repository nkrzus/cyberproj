using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

namespace cyberproj.Security;

public class CanaryOptions
{
    /// <summary>Token typu "Web bug / URL" z canarytokens.org - wywoływany po użyciu konta-pułapki.</summary>
    public string WebBugUrl { get; set; } = "";
    /// <summary>Token typu "DNS" z canarytokens.org - nazwa hosta umieszczona w pliku-wabiku.</summary>
    public string DnsHost { get; set; } = "";
    /// <summary>Loginy kont-pułapek. Nikt uprawniony z nich nie korzysta, więc każda próba logowania = incydent.</summary>
    public string[] DecoyLogins { get; set; } = Array.Empty<string>();
    /// <summary>Moduł 3 (zadanie dodatkowe): sekret uwierzytelniający webhook przychodzący z canarytokens.org.</summary>
    public string WebhookSecret { get; set; } = "";
}

public class CanaryService
{
    private static readonly TimeSpan MinAlertInterval = TimeSpan.FromSeconds(30);
    private static readonly ConcurrentDictionary<string, DateTime> LastAlert = new();

    private readonly CanaryOptions _o;
    private readonly IHttpClientFactory _http;
    private readonly ILogger<CanaryService> _log;

    public CanaryService(IOptions<CanaryOptions> options, IHttpClientFactory http, ILogger<CanaryService> log)
    {
        _o = options.Value;
        _http = http;
        _log = log;
    }

    public string DnsHost => _o.DnsHost;

    public bool IsDecoy(string login) =>
        _o.DecoyLogins.Any(d => string.Equals(d, login.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Wywołuje token "Web bug" - Canarytokens wysyła wtedy alert e-mail. Szczegóły incydentu trafiają w nagłówku User-Agent.
    /// Wysyłane w tle, żeby nie spowalniać odpowiedzi; co najwyżej jeden alert na login na 30 s.
    /// </summary>
    public void TriggerAccountAlert(string login, string? ip)
    {
        if (string.IsNullOrWhiteSpace(_o.WebBugUrl)) return;

        var now = DateTime.UtcNow;
        var key = login.ToLowerInvariant();
        if (LastAlert.TryGetValue(key, out var last) && now - last < MinAlertInterval) return;
        LastAlert[key] = now;

        var safeLogin = Regex.Replace(login, @"[^A-Za-z0-9._-]", "_");
        var safeIp = Regex.Replace(ip ?? "?", @"[^A-Za-z0-9.:]", "_");
        var url = _o.WebBugUrl;

        _ = Task.Run(async () =>
        {
            try
            {
                var client = _http.CreateClient();
                client.Timeout = TimeSpan.FromSeconds(5);
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.TryAddWithoutValidation("User-Agent",
                    $"cyberproj-honeytoken decoy-login={safeLogin} source-ip={safeIp}");
                using var resp = await client.SendAsync(req);
                _log.LogWarning("Canarytoken (web bug) wywołany, HTTP {Status}", (int)resp.StatusCode);
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Nie udało się wywołać Canarytoken");
            }
        });
    }
}
