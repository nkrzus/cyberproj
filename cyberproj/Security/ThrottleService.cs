using cyberproj.Data;
using cyberproj.Models;
using Microsoft.EntityFrameworkCore;

namespace cyberproj.Security;

/// <summary>
/// Limit błędnych prób logowania. Ten sam mechanizm obsługuje:
///  - klucz "login:xxx" - blokada konta (także dla loginów, które NIE istnieją - dzięki temu komunikat o blokadzie
///    nie zdradza, czy konto istnieje),
///  - klucz "ip:x.x.x.x" - blokada adresu IP niezależnie od loginu (ochrona przed password spraying).
/// </summary>
public class ThrottleService
{
    public static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(15);

    private readonly AppDbContext _db;
    public ThrottleService(AppDbContext db) => _db = db;

    public static string LoginKey(string login)
    {
        var s = login.Trim().ToLowerInvariant();
        return "login:" + (s.Length > 100 ? s[..100] : s);
    }

    public static string IpKey(string ip) => "ip:" + ip;

    /// <summary>Pozostały czas blokady albo null, jeśli klucz nie jest zablokowany.</summary>
    public async Task<TimeSpan?> GetLockRemainingAsync(string key)
    {
        var e = await _db.Throttles.AsNoTracking().FirstOrDefaultAsync(t => t.Key == key);
        if (e?.LockoutUntilUtc is DateTime until && until > DateTime.UtcNow)
            return until - DateTime.UtcNow;
        return null;
    }

    /// <summary>Rejestruje błędną próbę. Zwraca true, jeśli ta próba spowodowała nałożenie blokady.</summary>
    public async Task<bool> RegisterFailureAsync(string key, int maxAttempts)
    {
        var now = DateTime.UtcNow;
        try
        {
            var e = await _db.Throttles.FirstOrDefaultAsync(t => t.Key == key);
            if (e == null)
            {
                e = new ThrottleEntry { Key = key, WindowStartUtc = now };
                _db.Throttles.Add(e);
            }
            else if (now - e.WindowStartUtc > Window && (e.LockoutUntilUtc == null || e.LockoutUntilUtc <= now))
            {
                // okno liczenia prób minęło - zaczynamy od zera
                e.FailedCount = 0;
                e.WindowStartUtc = now;
                e.LockoutUntilUtc = null;
            }

            e.FailedCount++;
            bool locked = false;
            if (e.FailedCount >= maxAttempts)
            {
                e.LockoutUntilUtc = now.Add(LockoutDuration);
                e.FailedCount = 0;
                e.WindowStartUtc = now;
                locked = true;
            }

            await _db.SaveChangesAsync();
            await CleanupAsync(now);
            return locked;
        }
        catch (DbUpdateException)
        {
            // równoległe żądania botów mogą wstawić ten sam klucz jednocześnie - ignorujemy kolizję
            return false;
        }
    }

    public Task ResetAsync(string key) =>
        _db.Throttles.Where(t => t.Key == key).ExecuteDeleteAsync();

    public Task ClearAllAsync() => _db.Throttles.ExecuteDeleteAsync();

    private Task CleanupAsync(DateTime now)
    {
        var old = now.AddHours(-1);
        return _db.Throttles
            .Where(t => t.WindowStartUtc < old && (t.LockoutUntilUtc == null || t.LockoutUntilUtc < now))
            .ExecuteDeleteAsync();
    }
}
