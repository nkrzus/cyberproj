using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using cyberproj.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace cyberproj.Controllers;

/// <summary>
/// Moduł 3 (zadanie dodatkowe): odbiornik webhooków z canarytokens.org.
/// Po uruchomieniu tokenu Canarytokens wysyła żądanie HTTP POST z opisem incydentu (JSON),
/// które trafia do dziennika zdarzeń i tworzy powiadomienie (alert) w aplikacji.
/// </summary>
[AllowAnonymous]
[IgnoreAntiforgeryToken]
[Route("webhooks/canary")]
public class WebhookController : ControllerBase
{
    private readonly CanaryOptions _canary;
    private readonly SecurityLog _log;

    public WebhookController(IOptions<CanaryOptions> canary, SecurityLog log)
    {
        _canary = canary.Value;
        _log = log;
    }

    [HttpPost]
    public async Task<IActionResult> Receive([FromQuery] string? token)
    {
        var ip = HttpContext.ClientIp();
        var expectedSecret = _canary.WebhookSecret;

        if (string.IsNullOrWhiteSpace(expectedSecret))
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable,
                new { error = "Webhook Canarytokens nie jest skonfigurowany (brak Canary:WebhookSecret)." });
        }

        var provided = !string.IsNullOrWhiteSpace(token)
            ? token
            : Request.Headers["X-Canary-Webhook-Token"].ToString();

        if (!FixedTimeEquals(provided, expectedSecret))
        {
            await _log.LogAsync(
                SecurityEventTypes.CanaryWebhookUnauthorized,
                null,
                ip,
                "Odrzucono żądanie webhooka Canarytokens – niepoprawny lub brakujący token autoryzacyjny.",
                SecurityEventResults.Failure);
            return Unauthorized(new { error = "Niepoprawny token webhooka." });
        }

        string rawBody;
        using (var reader = new StreamReader(Request.Body, Encoding.UTF8))
        {
            rawBody = await reader.ReadToEndAsync();
        }

        string channel = "unknown";
        string memo = "Brak opisu";
        string srcIp = ip;
        string canaryToken = "-";
        string? time = null;

        if (!string.IsNullOrWhiteSpace(rawBody))
        {
            try
            {
                using var doc = JsonDocument.Parse(rawBody);
                var root = doc.RootElement;
                if (root.ValueKind == JsonValueKind.Object)
                {
                    channel = ReadString(root, "channel") ?? channel;
                    memo = ReadString(root, "memo") ?? memo;
                    srcIp = ReadString(root, "src_ip") ?? srcIp;
                    canaryToken = ReadString(root, "token") ?? canaryToken;
                    time = ReadString(root, "time");
                }
            }
            catch (JsonException)
            {
                memo = SecurityAuditFileStore.Sanitize(rawBody, 200, "Niepoprawny JSON");
            }
        }

        var details = $"Canarytoken uruchomiony (kanał: {channel}, token: {canaryToken}, źródło: {srcIp}, czas: {time ?? "brak"}, opis: {memo}).";

        await _log.LogAsync(
            SecurityEventTypes.CanaryWebhookReceived,
            "canarytokens",
            srcIp,
            details,
            SecurityEventResults.Failure);

        var alert = await _log.CreateAlertAsync(
            AlertRuleCodes.CanaryWebhook,
            "Critical",
            $"Alert Canarytokens ({channel})",
            $"Uruchomiono pułapkę Canarytokens ({memo}). Źródłowe IP: {srcIp}, kanał: {channel}.",
            "canarytokens",
            srcIp);

        return Ok(new { status = "received", alertId = alert.Id });
    }

    private static string? ReadString(JsonElement obj, string property)
    {
        if (obj.TryGetProperty(property, out var val))
        {
            return val.ValueKind == JsonValueKind.String ? val.GetString() : val.ToString();
        }
        return null;
    }

    private static bool FixedTimeEquals(string? a, string b)
    {
        if (string.IsNullOrEmpty(a)) return false;
        var ba = Encoding.UTF8.GetBytes(a);
        var bb = Encoding.UTF8.GetBytes(b);
        return ba.Length == bb.Length && CryptographicOperations.FixedTimeEquals(ba, bb);
    }
}
