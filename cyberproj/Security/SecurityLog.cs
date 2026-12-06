using cyberproj.Data;
using cyberproj.Models;
using Microsoft.EntityFrameworkCore;

namespace cyberproj.Security;

public static class SecurityEventTypes
{
    // Uwierzytelnianie i sesje
    public const string LoginSuccess = "LoginSuccess";
    public const string Logout = "Logout";
    public const string SessionExpired = "SessionExpired";
    public const string LoginFailed = "LoginFailed";
    public const string BlockedAccountLoginAttempt = "BlockedAccountLoginAttempt";
    public const string LoginLockout = "LoginLockout";
    public const string IpLockout = "IpLockout";
    public const string CaptchaFailed = "CaptchaFailed";

    // Hasła
    public const string PasswordChanged = "PasswordChanged";
    public const string PasswordChangeFailed = "PasswordChangeFailed";
    public const string PasswordCaptchaFailed = "PasswordChangeCaptchaFailed";
    public const string PasswordReset = "PasswordReset";

    // Zarządzanie użytkownikami, rolami i ustawieniami
    public const string UserCreated = "UserCreated";
    public const string UserUpdated = "UserUpdated";
    public const string UserRoleChanged = "UserRoleChanged";
    public const string UserBlocked = "UserBlocked";
    public const string UserUnblocked = "UserUnblocked";
    public const string UserDeleted = "UserDeleted";
    public const string SettingsChanged = "SettingsChanged";
    public const string LocksCleared = "LocksCleared";

    // Autoryzacja (RBAC)
    public const string AccessDenied = "AccessDenied";

    // Pułapki i Canarytokens
    public const string HoneypotTriggered = "HoneypotTriggered";
    public const string HoneytokenAccount = "HoneytokenAccountUsed";
    public const string HoneyfileAccessed = "HoneyfileAccessed";
    public const string CanaryWebhookReceived = "CanaryWebhookReceived";
    public const string CanaryWebhookUnauthorized = "CanaryWebhookUnauthorized";

    // Operacje na dzienniku i alerty
    public const string AuditLogVerified = "AuditLogVerified";
    public const string AuditLogExported = "AuditLogExported";
    public const string AlertAcknowledged = "AlertAcknowledged";
    public const string SecurityAlert = "SecurityAlert";

    public static readonly string[] All =
    {
        LoginSuccess, Logout, SessionExpired, LoginFailed, BlockedAccountLoginAttempt,
        LoginLockout, IpLockout, CaptchaFailed,
        PasswordChanged, PasswordChangeFailed, PasswordCaptchaFailed, PasswordReset,
        UserCreated, UserUpdated, UserRoleChanged, UserBlocked, UserUnblocked, UserDeleted,
        SettingsChanged, LocksCleared, AccessDenied,
        HoneypotTriggered, HoneytokenAccount, HoneyfileAccessed,
        CanaryWebhookReceived, CanaryWebhookUnauthorized,
        AuditLogVerified, AuditLogExported, AlertAcknowledged, SecurityAlert
    };

    public static readonly IReadOnlyDictionary<string, string> Labels = new Dictionary<string, string>
    {
        [LoginSuccess] = "Udane logowanie",
        [Logout] = "Wylogowanie",
        [SessionExpired] = "Wygaśnięcie sesji",
        [LoginFailed] = "Nieudane logowanie",
        [BlockedAccountLoginAttempt] = "Próba logowania na zablokowane konto",
        [LoginLockout] = "Blokada czasowa konta",
        [IpLockout] = "Blokada adresu IP",
        [CaptchaFailed] = "Błąd CAPTCHA (logowanie)",
        [PasswordChanged] = "Zmiana hasła",
        [PasswordChangeFailed] = "Nieudana zmiana hasła",
        [PasswordCaptchaFailed] = "Błąd CAPTCHA (zmiana hasła)",
        [PasswordReset] = "Reset hasła (OTP)",
        [UserCreated] = "Utworzenie użytkownika",
        [UserUpdated] = "Edycja użytkownika",
        [UserRoleChanged] = "Zmiana roli użytkownika",
        [UserBlocked] = "Zablokowanie użytkownika",
        [UserUnblocked] = "Odblokowanie użytkownika",
        [UserDeleted] = "Usunięcie użytkownika",
        [SettingsChanged] = "Zmiana ustawień",
        [LocksCleared] = "Wyczyszczenie blokad",
        [AccessDenied] = "Odmowa dostępu (403)",
        [HoneypotTriggered] = "Pułapka na boty (honeypot)",
        [HoneytokenAccount] = "Użycie konta-pułapki",
        [HoneyfileAccessed] = "Pobranie pliku-wabika",
        [CanaryWebhookReceived] = "Webhook Canarytokens",
        [CanaryWebhookUnauthorized] = "Nieautoryzowany webhook Canarytokens",
        [AuditLogVerified] = "Weryfikacja integralności dziennika",
        [AuditLogExported] = "Eksport dziennika",
        [AlertAcknowledged] = "Potwierdzenie alertu",
        [SecurityAlert] = "Wygenerowanie alertu bezpieczeństwa"
    };

    public static string DefaultResult(string type) => type switch
    {
        LoginSuccess or Logout or PasswordChanged or PasswordReset or
        UserCreated or UserUpdated or UserRoleChanged or UserBlocked or UserUnblocked or UserDeleted or
        SettingsChanged or LocksCleared or AuditLogExported or AlertAcknowledged
            => SecurityEventResults.Success,
        _ => SecurityEventResults.Failure
    };
}

public static class AlertRuleCodes
{
    public const string FailedLogins5In5Min = "FAILED_LOGINS_5_IN_5M";
    public const string BlockedAccount3In10Min = "BLOCKED_ACCOUNT_3_IN_10M";
    public const string CanaryWebhook = "CANARY_WEBHOOK";
}

/// <summary>
/// Centralna usługa rejestrowania zdarzeń bezpieczeństwa (Moduł 3, wariant 6):
/// - zapisuje każdy wpis do pliku tekstowego z łańcuchem MD5 (append-only, bez możliwości wyłączenia),
/// - uruchamia reguły detekcji incydentów i tworzy powiadomienia w aplikacji (oraz wpis alertu w dzienniku).
/// </summary>
public class SecurityLog
{
    private const int FailedLoginThreshold = 5;
    private static readonly TimeSpan FailedLoginWindow = TimeSpan.FromMinutes(5);

    private const int BlockedAccountThreshold = 3;
    private static readonly TimeSpan BlockedAccountWindow = TimeSpan.FromMinutes(10);

    private readonly SecurityAuditFileStore _store;
    private readonly AppDbContext _db;
    private readonly ILogger<SecurityLog> _logger;

    public SecurityLog(SecurityAuditFileStore store, AppDbContext db, ILogger<SecurityLog> logger)
    {
        _store = store;
        _db = db;
        _logger = logger;
    }

    public async Task<SecurityAuditEntry> LogAsync(
        string type,
        string? login,
        string? ip,
        string? details,
        string? result = null)
    {
        var effectiveResult = result ?? SecurityEventTypes.DefaultResult(type);
        var entry = await _store.AppendAsync(type, login, ip, effectiveResult, details);

        _logger.LogWarning("[SECURITY] #{Seq} {Type} result={Result} user={User} ip={Ip} {Details}",
            entry.Seq, entry.Action, entry.Result, entry.User, entry.IpAddress, entry.Details);

        await EvaluateRulesAsync(entry);
        return entry;
    }

    /// <summary>Tworzy alert bezpieczeństwa: zapisuje powiadomienie w aplikacji ORAZ wpis w dzienniku.</summary>
    public async Task<SecurityAlert> CreateAlertAsync(
        string ruleCode,
        string severity,
        string title,
        string message,
        string? targetLogin,
        string? ip)
    {
        var cleanLogin = string.IsNullOrWhiteSpace(targetLogin) ? null : SecurityAuditFileStore.Sanitize(targetLogin, 100);
        var cleanIp = string.IsNullOrWhiteSpace(ip) ? null : SecurityAuditFileStore.Sanitize(ip, 64);

        var alert = new SecurityAlert
        {
            CreatedAtUtc = DateTime.UtcNow,
            RuleCode = ruleCode,
            Severity = severity,
            Title = SecurityAuditFileStore.Sanitize(title, 150, "Alert bezpieczeństwa"),
            Message = SecurityAuditFileStore.Sanitize(message, 500, "-"),
            TargetLogin = cleanLogin,
            IpAddress = cleanIp,
            IsAcknowledged = false
        };

        _db.SecurityAlerts.Add(alert);
        await _db.SaveChangesAsync();

        // Wymaganie Modułu 3: każdy wygenerowany alert trafia również do dziennika zdarzeń.
        await _store.AppendAsync(
            SecurityEventTypes.SecurityAlert,
            cleanLogin,
            cleanIp,
            SecurityEventResults.Failure,
            $"[{ruleCode}] {alert.Title}: {alert.Message}");

        _logger.LogError("[SECURITY ALERT] [{Rule}] {Title} | user={User} ip={Ip} | {Message}",
            ruleCode, alert.Title, cleanLogin, cleanIp, alert.Message);

        return alert;
    }

    private async Task EvaluateRulesAsync(SecurityAuditEntry entry)
    {
        if (string.IsNullOrWhiteSpace(entry.User) || entry.User == "-")
            return;

        // Reguła wspólna (wszystkie warianty): >= 5 nieudanych logowań na jedno konto w ciągu 5 minut.
        if (entry.Action == SecurityEventTypes.LoginFailed ||
            entry.Action == SecurityEventTypes.BlockedAccountLoginAttempt)
        {
            int failedCount = await _store.CountRecentAsync(
                entry.User,
                FailedLoginWindow,
                SecurityEventTypes.LoginFailed,
                SecurityEventTypes.BlockedAccountLoginAttempt);

            if (failedCount >= FailedLoginThreshold &&
                !await HasRecentAlertAsync(AlertRuleCodes.FailedLogins5In5Min, entry.User, FailedLoginWindow))
            {
                await CreateAlertAsync(
                    AlertRuleCodes.FailedLogins5In5Min,
                    "High",
                    "Wiele nieudanych logowań na konto",
                    $"Wykryto {failedCount} nieudanych prób logowania na konto '{entry.User}' w ciągu ostatnich 5 minut (ostatnie IP: {entry.IpAddress}).",
                    entry.User,
                    entry.IpAddress);
            }
        }

        // Reguła wariantu 6: >= 3 próby logowania na zablokowane konto w ciągu 10 minut.
        if (entry.Action == SecurityEventTypes.BlockedAccountLoginAttempt)
        {
            int blockedCount = await _store.CountRecentAsync(
                entry.User,
                BlockedAccountWindow,
                SecurityEventTypes.BlockedAccountLoginAttempt);

            if (blockedCount >= BlockedAccountThreshold &&
                !await HasRecentAlertAsync(AlertRuleCodes.BlockedAccount3In10Min, entry.User, BlockedAccountWindow))
            {
                await CreateAlertAsync(
                    AlertRuleCodes.BlockedAccount3In10Min,
                    "Critical",
                    "Powtarzające się próby logowania na zablokowane konto",
                    $"Wykryto {blockedCount} próby logowania na zablokowane konto '{entry.User}' w ciągu ostatnich 10 minut (ostatnie IP: {entry.IpAddress}).",
                    entry.User,
                    entry.IpAddress);
            }
        }
    }

    private async Task<bool> HasRecentAlertAsync(string ruleCode, string targetLogin, TimeSpan cooldown)
    {
        var cutoff = DateTime.UtcNow - cooldown;
        return await _db.SecurityAlerts.AsNoTracking()
            .AnyAsync(a =>
                a.RuleCode == ruleCode &&
                a.TargetLogin != null &&
                a.TargetLogin.ToLower() == targetLogin.ToLower() &&
                a.CreatedAtUtc >= cutoff);
    }
}
