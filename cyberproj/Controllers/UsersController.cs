using cyberproj.Data;
using cyberproj.Models;
using cyberproj.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace cyberproj.Controllers;

// Podgląd listy: Administrator i Kierownik. Każda akcja zmieniająca dane wymaga users.manage (sprawdzane po stronie serwera).
[Authorize(Policy = Permissions.UsersView)]
public class UsersController : Controller
{
    private readonly AppDbContext _db;
    private readonly ThrottleService _throttle;
    private readonly SecurityLog _log;
    public UsersController(AppDbContext db, ThrottleService throttle, SecurityLog log)
    {
        _db = db;
        _throttle = throttle;
        _log = log;
    }

    public async Task<IActionResult> Index() =>
        View(await _db.Users.AsNoTracking().OrderBy(u => u.Login).ToListAsync());

    // ---------- Dodawanie ----------

    [HttpGet, Authorize(Policy = Permissions.UsersManage)]
    public IActionResult Create() => View(new CreateUserViewModel());

    [HttpPost, Authorize(Policy = Permissions.UsersManage)]
    public async Task<IActionResult> Create(CreateUserViewModel m)
    {
        m.Login = (m.Login ?? "").Trim();
        if (!Roles.Assignable.Contains(m.Role))
            ModelState.AddModelError(nameof(m.Role), "Nieprawidłowa rola.");
        if (m.Login.Length > 0 && await _db.Users.AnyAsync(u => u.Login == m.Login))
            ModelState.AddModelError(nameof(m.Login), "Użytkownik o takim loginie już istnieje.");
        if (!ModelState.IsValid) return View(m);

        var user = new AppUser
        {
            Login = m.Login,
            FullName = m.FullName.Trim(),
            Role = m.Role,
            CreatedAtUtc = DateTime.UtcNow
        };
        var otp = PasswordService.AssignOneTimePassword(user);
        _db.Users.Add(user);
        await _db.SaveChangesAsync();
        await _log.LogAsync(SecurityEventTypes.UserCreated, User.Identity?.Name, HttpContext.ClientIp(),
            $"Utworzono konto '{user.Login}' z rolą {user.Role}.", SecurityEventResults.Success);

        ShowOtp(user, otp);
        return RedirectToAction(nameof(Index));
    }

    // ---------- Edycja ----------

    [HttpGet, Authorize(Policy = Permissions.UsersManage)]
    public async Task<IActionResult> Edit(int id)
    {
        var u = await _db.Users.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id);
        if (u == null) return NotFound();
        if (IsAdminAccount(u)) return Protected();
        return View(new EditUserViewModel { Id = u.Id, Login = u.Login, FullName = u.FullName, Role = u.Role });
    }

    [HttpPost, Authorize(Policy = Permissions.UsersManage)]
    public async Task<IActionResult> Edit(int id, EditUserViewModel m)
    {
        var u = await _db.Users.FirstOrDefaultAsync(x => x.Id == id);
        if (u == null) return NotFound();
        if (IsAdminAccount(u)) return Protected();

        m.Id = u.Id; m.Login = u.Login;
        if (!Roles.Assignable.Contains(m.Role))
            ModelState.AddModelError(nameof(m.Role), "Nieprawidłowa rola.");
        if (!ModelState.IsValid) return View(m);

        var oldRole = u.Role;
        var oldName = u.FullName;
        u.FullName = m.FullName.Trim();
        u.Role = m.Role;
        await _db.SaveChangesAsync();

        if (!string.Equals(oldRole, u.Role, StringComparison.Ordinal))
        {
            await _log.LogAsync(SecurityEventTypes.UserRoleChanged, User.Identity?.Name, HttpContext.ClientIp(),
                $"Zmieniono rolę użytkownika '{u.Login}' z {oldRole} na {u.Role}.", SecurityEventResults.Success);
        }
        else if (!string.Equals(oldName, u.FullName, StringComparison.Ordinal))
        {
            await _log.LogAsync(SecurityEventTypes.UserUpdated, User.Identity?.Name, HttpContext.ClientIp(),
                $"Zaktualizowano dane użytkownika '{u.Login}'.", SecurityEventResults.Success);
        }
        TempData["Success"] = $"Zapisano zmiany użytkownika {u.Login}.";
        return RedirectToAction(nameof(Index));
    }

    // ---------- Blokowanie / odblokowanie ----------

    [HttpPost, Authorize(Policy = Permissions.UsersManage)]
    public async Task<IActionResult> ToggleBlock(int id)
    {
        var u = await _db.Users.FirstOrDefaultAsync(x => x.Id == id);
        if (u == null) return NotFound();
        if (IsAdminAccount(u) || u.Id == User.UserId()) return Protected();

        u.IsBlocked = !u.IsBlocked;
        if (u.IsBlocked)
            _db.Sessions.RemoveRange(_db.Sessions.Where(s => s.UserId == u.Id)); // natychmiastowe wylogowanie
        await _db.SaveChangesAsync();
        await _log.LogAsync(
            u.IsBlocked ? SecurityEventTypes.UserBlocked : SecurityEventTypes.UserUnblocked,
            User.Identity?.Name,
            HttpContext.ClientIp(),
            u.IsBlocked
                ? $"Zablokowano konto '{u.Login}' i unieważniono jego sesje."
                : $"Odblokowano konto '{u.Login}'.",
            SecurityEventResults.Success);
        TempData["Success"] = u.IsBlocked ? $"Zablokowano konto {u.Login}." : $"Odblokowano konto {u.Login}.";
        return RedirectToAction(nameof(Index));
    }

    // ---------- Reset hasła (nowe hasło jednorazowe) ----------

    [HttpPost, Authorize(Policy = Permissions.UsersManage)]
    public async Task<IActionResult> ResetPassword(int id)
    {
        var u = await _db.Users.FirstOrDefaultAsync(x => x.Id == id);
        if (u == null) return NotFound();
        if (u.Id == User.UserId()) return Protected();

        var otp = PasswordService.AssignOneTimePassword(u);
        _db.Sessions.RemoveRange(_db.Sessions.Where(s => s.UserId == u.Id));
        await _db.SaveChangesAsync();
        await _throttle.ResetAsync(ThrottleService.LoginKey(u.Login)); // reset hasła zdejmuje też blokadę czasową
        await _log.LogAsync(SecurityEventTypes.PasswordReset, User.Identity?.Name, HttpContext.ClientIp(),
            $"Zresetowano hasło użytkownika '{u.Login}' (wygenerowano hasło jednorazowe).", SecurityEventResults.Success);
        ShowOtp(u, otp);
        return RedirectToAction(nameof(Index));
    }

    // ---------- Usuwanie ----------

    [HttpPost, Authorize(Policy = Permissions.UsersManage)]
    public async Task<IActionResult> Delete(int id)
    {
        var u = await _db.Users.FirstOrDefaultAsync(x => x.Id == id);
        if (u == null) return NotFound();
        if (IsAdminAccount(u) || u.Id == User.UserId()) return Protected();

        var deletedLogin = u.Login;
        var deletedRole = u.Role;
        _db.Users.Remove(u); // sesje i historia haseł usuwane kaskadowo
        await _db.SaveChangesAsync();
        await _log.LogAsync(SecurityEventTypes.UserDeleted, User.Identity?.Name, HttpContext.ClientIp(),
            $"Usunięto konto użytkownika '{deletedLogin}' (rola: {deletedRole}).", SecurityEventResults.Success);
        TempData["Success"] = $"Usunięto użytkownika {deletedLogin}.";
        return RedirectToAction(nameof(Index));
    }

    // ---------- Helpers ----------

    private static bool IsAdminAccount(AppUser u) =>
        string.Equals(u.Login, AuthConstants.AdminLogin, StringComparison.OrdinalIgnoreCase);

    private IActionResult Protected()
    {
        TempData["Error"] = "Ta operacja nie jest dozwolona dla konta ADMIN ani dla własnego konta.";
        return RedirectToAction(nameof(Index));
    }

    private void ShowOtp(AppUser u, string otp)
    {
        TempData["OtpLogin"] = u.Login;
        TempData["Otp"] = otp;
        TempData["OtpUntil"] = u.OneTimePasswordExpiresAtUtc!.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
    }
}
