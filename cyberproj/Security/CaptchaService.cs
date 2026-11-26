using System.Text.Json;
using Microsoft.Extensions.Options;

namespace cyberproj.Security;

public class CaptchaOptions
{
    public bool Enabled { get; set; } = true;
    /// <summary>Turnstile (Cloudflare) | HCaptcha | ReCaptcha (klasyczna v2)</summary>
    public string Provider { get; set; } = "Turnstile";
    public string SiteKey { get; set; } = "";
    public string SecretKey { get; set; } = "";
}

/// <summary>
/// Weryfikacja tokenu CAPTCHA po stronie serwera (secret key nigdy nie trafia do przeglądarki).
/// Token jest jednorazowy i krótko ważny (Turnstile: 300 s) - to gwarantuje dostawca przy weryfikacji.
/// Pusty / brakujący token jest odrzucany lokalnie, bez wywołania API.
/// </summary>
public class CaptchaService
{
    private readonly CaptchaOptions _o;
    private readonly HttpClient _http;
    private readonly ILogger<CaptchaService> _log;

    public CaptchaService(IOptions<CaptchaOptions> options, HttpClient http, ILogger<CaptchaService> log)
    {
        _o = options.Value;
        _http = http;
        _log = log;
    }

    public bool Active => _o.Enabled && !string.IsNullOrWhiteSpace(_o.SiteKey) && !string.IsNullOrWhiteSpace(_o.SecretKey);
    public string SiteKey => _o.SiteKey;

    private (string Script, string Css, string Field, string Verify) Profile =>
        _o.Provider.ToLowerInvariant() switch
        {
            "hcaptcha" => ("https://js.hcaptcha.com/1/api.js", "h-captcha", "h-captcha-response",
                           "https://api.hcaptcha.com/siteverify"),
            "recaptcha" => ("https://www.google.com/recaptcha/api.js", "g-recaptcha", "g-recaptcha-response",
                            "https://www.google.com/recaptcha/api/siteverify"),
            _ => ("https://challenges.cloudflare.com/turnstile/v0/api.js", "cf-turnstile", "cf-turnstile-response",
                  "https://challenges.cloudflare.com/turnstile/v0/siteverify")
        };

    public string ScriptUrl => Profile.Script;
    public string WidgetClass => Profile.Css;
    /// <summary>Nazwa pola formularza, w którym widget wysyła token.</summary>
    public string ResponseField => Profile.Field;

    public async Task<bool> VerifyAsync(string? token, string? remoteIp)
    {
        if (!Active) return true;
        if (string.IsNullOrWhiteSpace(token) || token.Length > 4096) return false;

        try
        {
            var form = new List<KeyValuePair<string, string>>
            {
                new("secret", _o.SecretKey),
                new("response", token)
            };
            if (!string.IsNullOrEmpty(remoteIp) && remoteIp != "unknown")
                form.Add(new("remoteip", remoteIp));

            using var resp = await _http.PostAsync(Profile.Verify, new FormUrlEncodedContent(form));
            if (!resp.IsSuccessStatusCode)
            {
                _log.LogWarning("CAPTCHA siteverify zwróciło HTTP {Status}", (int)resp.StatusCode);
                return false;
            }

            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
            return doc.RootElement.TryGetProperty("success", out var ok) && ok.ValueKind == JsonValueKind.True;
        }
        catch (Exception ex)
        {
            // Fail closed: gdy nie da się zweryfikować tokenu, żądanie jest odrzucane.
            _log.LogWarning(ex, "Błąd weryfikacji CAPTCHA");
            return false;
        }
    }
}
