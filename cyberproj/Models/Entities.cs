namespace cyberproj.Models;

public static class Roles
{
    public const string Administrator = "Administrator";
    public const string Kierownik = "Kierownik";
    public const string Redaktor = "Redaktor";
    public const string Czytelnik = "Czytelnik";

    public static readonly string[] All = { Administrator, Kierownik, Redaktor, Czytelnik };
    // Administrator to stałe konto ADMIN - nie można nadać tej roli nowym użytkownikom.
    public static readonly string[] Assignable = { Kierownik, Redaktor, Czytelnik };
}

public class AppUser
{
    public int Id { get; set; }
    public string Login { get; set; } = "";
    public string FullName { get; set; } = "";
    public string Role { get; set; } = Roles.Czytelnik;
    public string PasswordHash { get; set; } = "";
    public bool IsBlocked { get; set; }
    public bool MustChangePassword { get; set; }
    public DateTime PasswordChangedAtUtc { get; set; }
    public DateTime? OneTimePasswordExpiresAtUtc { get; set; }
    public DateTime CreatedAtUtc { get; set; }
    public List<PasswordHistoryEntry> PasswordHistory { get; set; } = new();
}

public class PasswordHistoryEntry
{
    public int Id { get; set; }
    public int UserId { get; set; }
    public string Hash { get; set; } = "";
    public DateTime CreatedAtUtc { get; set; }
}

/// <summary>Sesja po stronie serwera. Cookie zawiera tylko losowy identyfikator.</summary>
public class UserSession
{
    public string Id { get; set; } = "";
    public int UserId { get; set; }
    public AppUser User { get; set; } = null!;
    public DateTime CreatedAtUtc { get; set; }
    public DateTime LastActivityUtc { get; set; }
}

public class AppSettings
{
    public int Id { get; set; }
    public int MinPasswordLength { get; set; } = 15;          // wariant 6: 15
    public bool PassphrasePolicyEnabled { get; set; } = false; // wariant 6: fraza hasłowa (włącza admin)
    public int PasswordValidityDays { get; set; } = 0;         // 0 = hasło bezterminowe
    public int SessionIdleMinutes { get; set; } = 5;
    public int MaxFailedLogins { get; set; } = 5;              // moduł 2: limit prób na konto (blokada 15 min)
    public int MaxFailedLoginsPerIp { get; set; } = 20;        // moduł 2 (dodatkowe): limit prób z jednego IP
}

public class Article
{
    public int Id { get; set; }
    public string Title { get; set; } = "";
    public string Content { get; set; } = "";
    public int AuthorId { get; set; }
    public string AuthorLogin { get; set; } = "";
    public bool IsPublished { get; set; }
    public DateTime CreatedAtUtc { get; set; }
}

/// <summary>Licznik błędnych prób. Klucz: "login:xxx" (także dla nieistniejących loginów) lub "ip:1.2.3.4".</summary>
public class ThrottleEntry
{
    public string Key { get; set; } = "";
    public int FailedCount { get; set; }
    public DateTime WindowStartUtc { get; set; }
    public DateTime? LockoutUntilUtc { get; set; }
}

/// <summary>Dziennik zdarzeń bezpieczeństwa (podgląd pomocniczy w bazie).</summary>
public class SecurityEvent
{
    public int Id { get; set; }
    public DateTime TimestampUtc { get; set; }
    public string Type { get; set; } = "";
    public string? Login { get; set; }
    public string? IpAddress { get; set; }
    public string? Details { get; set; }
}

/// <summary>Moduł 3 (wariant 6): alert bezpieczeństwa wyświetlany jako powiadomienie w aplikacji.</summary>
public class SecurityAlert
{
    public int Id { get; set; }
    public DateTime CreatedAtUtc { get; set; }
    public string RuleCode { get; set; } = "";
    public string Severity { get; set; } = "High";
    public string Title { get; set; } = "";
    public string Message { get; set; } = "";
    public string? TargetLogin { get; set; }
    public string? IpAddress { get; set; }
    public bool IsAcknowledged { get; set; }
    public string? AcknowledgedBy { get; set; }
    public DateTime? AcknowledgedAtUtc { get; set; }
}
