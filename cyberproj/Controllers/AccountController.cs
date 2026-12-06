using System.Security.Cryptography;
using cyberproj.Data;
using cyberproj.Models;
using cyberproj.Security;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace cyberproj.Controllers;

public class AccountController : Controller
{
    private const string GenericError = "Login lub hasło niepoprawne";

    private readonly AppDbContext _db;
    private readonly ThrottleService _throttle;
    private readonly SecurityLog _log;
    private readonly CaptchaService _captcha;
    private readonly CanaryService _canary;
    private readonly IWebHostEnvironment _env;

    public AccountController(AppDbContext db, ThrottleService throttle, SecurityLog log,
        CaptchaService captcha, CanaryService canary, IWebHostEnvironment env)
    {
        _db = db;
        _throttle = throttle;
        _log = log;
        _captcha = captcha;
        _canary = canary;
        _env = env;
    }

    // ---------- Logowanie ----------

    [HttpGet, AllowAnonymous]
    public IActionResult Login(string? reason)
    {
        if (User.Identity?.IsAuthenticated == true) return RedirectToAction("Index", "Home");
        ViewBag.Info = reason switch
        {
            "timeout" => "Zostałeś wylogowany z powodu bezczynności.",
            "expired" => "Sesja wygasła. Zaloguj się ponownie.",
            "logout" => "Wylogowano pomyślnie.",
            _ => null
        };
        return View(new LoginViewModel());
    }

    [HttpPost, AllowAnonymous]
    public async Task<IActionResult> Login(LoginViewModel m)
    {
        var ip = HttpContext.ClientIp();
        var ipKey = ThrottleService.IpKey(ip);
        var login = (m.Login ?? "").Trim();
        var settings = await _db.GetSettingsAsync();

        // 1. PUŁAPKA NA BOTÓW: ukryte pole wypełnione = bot. Odpowiedź identyczna jak przy złym haśle.
        if (!string.IsNullOrEmpty(m.Website))
        {
            await _throttle.RegisterFailureAsync(ipKey, settings.MaxFailedLoginsPerIp);
            await _log.LogAsync(SecurityEventTypes.HoneypotTriggered, login, ip, "Wypełniono ukryte pole formularza (bot).");
            return Fail(m, "honeypot", GenericError);
        }

        if (!ModelState.IsValid) return View(m);

        // 2. LIMIT Z ADRESU IP (niezależnie od loginu - ochrona przed password spraying)
        var ipLock = await _throttle.GetLockRemainingAsync(ipKey);
        if (ipLock != null)
        {
            await _log.LogAsync(SecurityEventTypes.LoginFailed, login, ip,
                "Próba logowania z czasowo zablokowanego adresu IP.", SecurityEventResults.Failure);
            return Fail(m, "ip-locked", "Zbyt wiele nieudanych prób logowania z Twojego adresu IP.", 429, ipLock);
        }

        // 3. CAPTCHA (token jednorazowy, weryfikowany po stronie serwera)
        var token = Request.Form[_captcha.ResponseField].ToString();
        if (!await _captcha.VerifyAsync(token, ip))
        {
            await _log.LogAsync(SecurityEventTypes.CaptchaFailed, login, ip, "Brak lub niepoprawny token CAPTCHA.");
            return Fail(m, "captcha", "Weryfikacja CAPTCHA nie powiodła się. Spróbuj ponownie.", 400);
        }

        // 4. BLOKADA KONTA (działa też dla nieistniejących loginów - brak wycieku informacji o kontach)
        var loginKey = ThrottleService.LoginKey(login);
        var loginLock = await _throttle.GetLockRemainingAsync(loginKey);
        if (loginLock != null)
        {
            await _log.LogAsync(SecurityEventTypes.BlockedAccountLoginAttempt, login, ip,
                "Próba logowania na czasowo zablokowane konto (aktywna blokada brute-force).", SecurityEventResults.Failure);
            return Fail(m, "login-locked", "Zbyt wiele nieudanych prób logowania. Konto jest czasowo zablokowane.", 429, loginLock);
        }

        // 5. KONTO-PUŁAPKA (honeytoken): każda próba = incydent + alert Canarytokens
        if (_canary.IsDecoy(login))
        {
            PasswordHasher.Verify(m.Password, PasswordHasher.DummyHash); // wyrównanie czasu odpowiedzi
            await _throttle.RegisterFailureAsync(ipKey, settings.MaxFailedLoginsPerIp);
            await _log.LogAsync(SecurityEventTypes.HoneytokenAccount, login, ip,
                "Próba logowania na konto-pułapkę. Wysłano alert Canarytokens.");
            _canary.TriggerAccountAlert(login, ip);
            return Fail(m, "honeytoken", GenericError);
        }

        // 6. Weryfikacja danych logowania
        var user = await _db.Users.FirstOrDefaultAsync(u => u.Login == login);
        bool passwordOk = PasswordHasher.Verify(m.Password, user?.PasswordHash ?? PasswordHasher.DummyHash);

        if (user == null || user.IsBlocked || !passwordOk)
        {
            if (user != null && user.IsBlocked)
            {
                await _log.LogAsync(SecurityEventTypes.BlockedAccountLoginAttempt, user.Login, ip,
                    "Próba logowania na konto zablokowane przez administratora.", SecurityEventResults.Failure);
            }
            else
            {
                await _log.LogAsync(SecurityEventTypes.LoginFailed, login, ip,
                    "Niepoprawny login lub hasło.", SecurityEventResults.Failure);
            }
            bool accountLocked = await _throttle.RegisterFailureAsync(loginKey, settings.MaxFailedLogins);
            bool ipLocked = await _throttle.RegisterFailureAsync(ipKey, settings.MaxFailedLoginsPerIp);

            if (accountLocked)
            {
                await _log.LogAsync(SecurityEventTypes.LoginLockout, login, ip,
                    $"Konto zablokowane na {ThrottleService.LockoutDuration.TotalMinutes:0} min po {settings.MaxFailedLogins} błędnych próbach.");
                return Fail(m, "login-locked", "Zbyt wiele nieudanych prób logowania. Konto jest czasowo zablokowane.",
                    429, ThrottleService.LockoutDuration);
            }
            if (ipLocked)
            {
                await _log.LogAsync(SecurityEventTypes.IpLockout, login, ip,
                    $"Adres IP zablokowany na {ThrottleService.LockoutDuration.TotalMinutes:0} min po {settings.MaxFailedLoginsPerIp} błędnych próbach.");
                return Fail(m, "ip-locked", "Zbyt wiele nieudanych prób logowania z Twojego adresu IP.",
                    429, ThrottleService.LockoutDuration);
            }
            return Fail(m, "invalid-credentials", GenericError);
        }

        var now = DateTime.UtcNow;
        if (user.OneTimePasswordExpiresAtUtc != null && user.OneTimePasswordExpiresAtUtc < now)
        {
            await _log.LogAsync(SecurityEventTypes.LoginFailed, user.Login, ip,
                "Próba logowania z wygasłym hasłem jednorazowym.", SecurityEventResults.Failure);
            ModelState.AddModelError("", "Hasło jednorazowe wygasło. Skontaktuj się z administratorem.");
            m.Password = "";
            return View(m);
        }

        await _throttle.ResetAsync(loginKey);

        // Wygaśnięcie ważności hasła => wymuszona zmiana
        if (!user.MustChangePassword && settings.PasswordValidityDays > 0 &&
            user.PasswordChangedAtUtc.AddDays(settings.PasswordValidityDays) < now)
            user.MustChangePassword = true;

        var session = new UserSession
        {
            Id = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)), // nowy, losowy ID przy każdym logowaniu
            UserId = user.Id,
            CreatedAtUtc = now,
            LastActivityUtc = now
        };
        _db.Sessions.Add(session);
        var cutoff = now.AddDays(-1);
        _db.Sessions.RemoveRange(_db.Sessions.Where(s => s.UserId == user.Id && s.LastActivityUtc < cutoff));
        await _db.SaveChangesAsync();

        await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme,
            SessionHelper.BuildPrincipal(user, session.Id));
        await _log.LogAsync(SecurityEventTypes.LoginSuccess, user.Login, ip, "Zalogowano poprawnie.", SecurityEventResults.Success);

        return user.MustChangePassword
            ? RedirectToAction(nameof(FirstLogin))
            : RedirectToAction("Index", "Home");
    }

    /// <summary>Odpowiedź na nieudane logowanie. Dla blokad: kod 429 + Retry-After + licznik pozostałego czasu.</summary>
    private IActionResult Fail(LoginViewModel m, string reason, string message, int status = 200, TimeSpan? lockRemaining = null)
    {
        m.Password = "";
        ViewBag.Reason = reason;
        if (lockRemaining is TimeSpan remaining)
        {
            int seconds = (int)Math.Ceiling(remaining.TotalSeconds);
            ViewBag.LockSeconds = seconds;
            ViewBag.LockMessage = message;
            Response.Headers["Retry-After"] = seconds.ToString();
        }
        else
        {
            ModelState.AddModelError("", message);
        }
        // Tylko w trybie Development: nagłówek ułatwiający skryptowi testowemu rozpoznanie zadziałałej ochrony.
        if (_env.IsDevelopment()) Response.Headers["X-Debug-Reason"] = reason;
        Response.StatusCode = status;
        return View("Login", m);
    }

    // ---------- Wylogowanie ----------

    [HttpPost]
    public async Task<IActionResult> Logout()
    {
        var login = User.Identity?.Name;
        var sid = User.FindFirst(AuthConstants.SessionIdClaim)?.Value;
        if (sid != null)
        {
            var s = await _db.Sessions.FirstOrDefaultAsync(x => x.Id == sid);
            if (s != null) { _db.Sessions.Remove(s); await _db.SaveChangesAsync(); }
        }
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        await _log.LogAsync(SecurityEventTypes.Logout, login, HttpContext.ClientIp(), "Wylogowanie użytkownika.", SecurityEventResults.Success);
        return RedirectToAction(nameof(Login), new { reason = "logout" });
    }

    // ---------- Pierwsze logowanie (wymuszona zmiana hasła) ----------

    [HttpGet]
    public async Task<IActionResult> FirstLogin()
    {
        var user = await CurrentUserAsync();
        if (user == null || !user.MustChangePassword) return RedirectToAction("Index", "Home");
        await FillHint();
        ViewBag.Forced = true;
        return View("ChangePassword", new ChangePasswordViewModel());
    }

    [HttpPost]
    public async Task<IActionResult> FirstLogin(ChangePasswordViewModel m)
    {
        var user = await CurrentUserAsync();
        if (user == null || !user.MustChangePassword) return RedirectToAction("Index", "Home");
        if (!await PasswordCaptchaOkAsync()) return await CaptchaRejected(m, forced: true);
        return await ApplyChange(user, m, forced: true);
    }

    // ---------- Zmiana hasła (wymaga starego hasła i CAPTCHA) ----------

    [HttpGet]
    public async Task<IActionResult> ChangePassword()
    {
        await FillHint();
        ViewBag.Forced = false;
        return View(new ChangePasswordViewModel());
    }

    [HttpPost]
    public async Task<IActionResult> ChangePassword(ChangePasswordViewModel m)
    {
        var user = await CurrentUserAsync();
        if (user == null) return RedirectToAction(nameof(Login));

        // Formularz bez poprawnego tokenu CAPTCHA jest odrzucany zanim sprawdzimy hasła.
        if (!await PasswordCaptchaOkAsync()) return await CaptchaRejected(m, forced: false);

        if (string.IsNullOrEmpty(m.OldPassword) || !PasswordHasher.Verify(m.OldPassword, user.PasswordHash))
            ModelState.AddModelError(nameof(m.OldPassword), "Stare hasło jest niepoprawne.");

        return await ApplyChange(user, m, forced: false);
    }

    private async Task<bool> PasswordCaptchaOkAsync()
    {
        var token = Request.Form[_captcha.ResponseField].ToString();
        if (await _captcha.VerifyAsync(token, HttpContext.ClientIp())) return true;
        await _log.LogAsync(SecurityEventTypes.PasswordCaptchaFailed, User.Identity?.Name, HttpContext.ClientIp(),
            "Żądanie zmiany hasła bez poprawnego tokenu CAPTCHA - odrzucone.");
        return false;
    }

    private async Task<IActionResult> CaptchaRejected(ChangePasswordViewModel m, bool forced)
    {
        await FillHint();
        ViewBag.Forced = forced;
        ModelState.AddModelError("", "Weryfikacja CAPTCHA nie powiodła się. Spróbuj ponownie.");
        m.OldPassword = m.NewPassword = m.ConfirmPassword = "";
        if (_env.IsDevelopment()) Response.Headers["X-Debug-Reason"] = "captcha";
        Response.StatusCode = StatusCodes.Status400BadRequest;
        return View("ChangePassword", m);
    }

    private async Task<IActionResult> ApplyChange(AppUser user, ChangePasswordViewModel m, bool forced)
    {
        var settings = await _db.GetSettingsAsync();
        ViewBag.Forced = forced;
        ViewBag.Hint = PasswordPolicy.Describe(settings);

        if (ModelState.IsValid)
        {
            foreach (var e in await PasswordService.ValidateNewAsync(_db, user, m.NewPassword, settings))
                ModelState.AddModelError(nameof(m.NewPassword), e);
        }

        if (!ModelState.IsValid)
        {
            var reasons = ModelState.Values
                .SelectMany(v => v.Errors)
                .Select(e => e.ErrorMessage)
                .Where(msg => !string.IsNullOrWhiteSpace(msg))
                .Distinct();
            await _log.LogAsync(SecurityEventTypes.PasswordChangeFailed, user.Login, HttpContext.ClientIp(),
                $"Nieudana zmiana hasła: {string.Join("; ", reasons)}", SecurityEventResults.Failure);
            m.OldPassword = m.NewPassword = m.ConfirmPassword = "";
            return View("ChangePassword", m);
        }

        PasswordService.SetPassword(user, m.NewPassword);

        // Unieważnij pozostałe sesje tego użytkownika
        var sid = User.FindFirst(AuthConstants.SessionIdClaim)?.Value;
        _db.Sessions.RemoveRange(_db.Sessions.Where(s => s.UserId == user.Id && s.Id != sid));
        await _db.SaveChangesAsync();
        await _log.LogAsync(SecurityEventTypes.PasswordChanged, user.Login, HttpContext.ClientIp(),
            forced ? "Wymuszona zmiana hasła (pierwsze logowanie lub wygaśnięcie)." : "Zmiana hasła przez użytkownika.",
            SecurityEventResults.Success);

        TempData["Success"] = "Hasło zostało zmienione.";
        return RedirectToAction("Index", "Home");
    }

    // ---------- Helpers ----------

    private Task<AppUser?> CurrentUserAsync() =>
        _db.Users.Include(u => u.PasswordHistory).FirstOrDefaultAsync(u => u.Id == User.UserId());

    private async Task FillHint() => ViewBag.Hint = PasswordPolicy.Describe(await _db.GetSettingsAsync());
}
