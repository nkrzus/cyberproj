using System.ComponentModel.DataAnnotations;

namespace cyberproj.Models;

public class LoginViewModel
{
    [Required(ErrorMessage = "Podaj login.")]
    public string Login { get; set; } = "";

    [Required(ErrorMessage = "Podaj hasło.")]
    [DataType(DataType.Password)]
    public string Password { get; set; } = "";

    // Pułapka na boty: ukryte pole, które człowiek zostawia puste.
    public string? Website { get; set; }
}

public class ChangePasswordViewModel
{
    [DataType(DataType.Password)]
    public string? OldPassword { get; set; }

    [Required(ErrorMessage = "Podaj nowe hasło.")]
    [DataType(DataType.Password)]
    public string NewPassword { get; set; } = "";

    [Required(ErrorMessage = "Powtórz nowe hasło.")]
    [DataType(DataType.Password)]
    [Compare(nameof(NewPassword), ErrorMessage = "Hasła nie są identyczne.")]
    public string ConfirmPassword { get; set; } = "";
}

public class CreateUserViewModel
{
    [Required(ErrorMessage = "Podaj login."), StringLength(50, MinimumLength = 3)]
    [RegularExpression(@"^[A-Za-z0-9._-]+$", ErrorMessage = "Dozwolone: litery, cyfry, kropka, myślnik, podkreślenie.")]
    public string Login { get; set; } = "";

    [Required(ErrorMessage = "Podaj imię i nazwisko."), StringLength(100)]
    public string FullName { get; set; } = "";

    [Required]
    public string Role { get; set; } = Roles.Czytelnik;
}

public class EditUserViewModel
{
    public int Id { get; set; }
    public string Login { get; set; } = "";

    [Required(ErrorMessage = "Podaj imię i nazwisko."), StringLength(100)]
    public string FullName { get; set; } = "";

    [Required]
    public string Role { get; set; } = Roles.Czytelnik;
}

public class SettingsViewModel
{
    [Range(15, 128, ErrorMessage = "Minimalna długość: 15-128.")]
    [Display(Name = "Minimalna długość hasła")]
    public int MinPasswordLength { get; set; }

    [Display(Name = "Wymagaj frazy hasłowej (min. 3 słowa oddzielone spacją lub myślnikiem)")]
    public bool PassphrasePolicyEnabled { get; set; }

    [Range(0, 365, ErrorMessage = "Ważność hasła: 0-365 dni.")]
    [Display(Name = "Ważność hasła w dniach (0 = bezterminowo)")]
    public int PasswordValidityDays { get; set; }

    [Range(1, 240, ErrorMessage = "Czas bezczynności: 1-240 minut.")]
    [Display(Name = "Czas bezczynności sesji (minuty)")]
    public int SessionIdleMinutes { get; set; }

    [Range(1, 20, ErrorMessage = "Limit prób: 1-20.")]
    [Display(Name = "Liczba błędnych logowań, po której konto jest blokowane na 15 minut")]
    public int MaxFailedLogins { get; set; }

    [Range(1, 200, ErrorMessage = "Limit prób z IP: 1-200.")]
    [Display(Name = "Liczba błędnych logowań z jednego adresu IP (niezależnie od loginu), po której adres jest blokowany na 15 minut")]
    public int MaxFailedLoginsPerIp { get; set; }
}

public class SecurityPageViewModel
{
    public List<cyberproj.Security.SecurityAuditEntry> Events { get; set; } = new();
    public int TotalMatchingCount { get; set; }
    public List<ThrottleEntry> Locks { get; set; } = new();
    public List<SecurityAlert> Alerts { get; set; } = new();
    public int UnacknowledgedAlertCount { get; set; }
    public cyberproj.Security.IntegrityVerificationResult? Verification { get; set; }
    public string LogFilePath { get; set; } = "";

    public string? FilterUser { get; set; }
    public string? FilterFrom { get; set; }
    public string? FilterTo { get; set; }
    public string? FilterAction { get; set; }
    public string? FilterResult { get; set; }
}

public class ArticleViewModel
{
    public int Id { get; set; }

    [Required(ErrorMessage = "Podaj tytuł."), StringLength(200)]
    public string Title { get; set; } = "";

    [Required(ErrorMessage = "Podaj treść."), StringLength(5000)]
    public string Content { get; set; } = "";
}
