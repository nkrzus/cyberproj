using cyberproj.Data;
using cyberproj.Models;

namespace cyberproj.Security;

public static class SecurityEventTypes
{
    public const string LoginSuccess = "LoginSuccess";
    public const string LoginFailed = "LoginFailed";
    public const string LoginLockout = "LoginLockout";
    public const string IpLockout = "IpLockout";
    public const string CaptchaFailed = "CaptchaFailed";
    public const string PasswordCaptchaFailed = "PasswordChangeCaptchaFailed";
    public const string PasswordChanged = "PasswordChanged";
    public const string HoneypotTriggered = "HoneypotTriggered";
    public const string HoneytokenAccount = "HoneytokenAccountUsed";
    public const string HoneyfileAccessed = "HoneyfileAccessed";
}

/// <summary>Zapis zdarzeń bezpieczeństwa do bazy (widoczne w panelu admina) i do logu aplikacji.</summary>
public class SecurityLog
{
    private readonly AppDbContext _db;
    private readonly ILogger<SecurityLog> _logger;

    public SecurityLog(AppDbContext db, ILogger<SecurityLog> logger)
    {
        _db = db;
        _logger = logger;
    }

    public async Task LogAsync(string type, string? login, string? ip, string? details)
    {
        _db.SecurityEvents.Add(new SecurityEvent
        {
            TimestampUtc = DateTime.UtcNow,
            Type = type,
            Login = Trim(login, 100),
            IpAddress = Trim(ip, 64),
            Details = Trim(details, 500)
        });
        await _db.SaveChangesAsync();
        _logger.LogWarning("[SECURITY] {Type} login={Login} ip={Ip} {Details}", type, login, ip, details);
    }

    private static string? Trim(string? s, int max) =>
        s == null ? null : (s.Length > max ? s[..max] : s);
}
