using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

namespace cyberproj.Security;

public class SecurityAuditOptions
{
    /// <summary>Ścieżka do pliku tekstowego dziennika (względem ContentRootPath lub absolutna).</summary>
    public string LogFilePath { get; set; } = "logs/security.log";
}

public static class SecurityEventResults
{
    public const string Success = "SUKCES";
    public const string Failure = "BŁĄD";
}

public class SecurityAuditEntry
{
    public int LineNumber { get; set; }
    public long Seq { get; set; }
    public DateTime TimestampUtc { get; set; }
    public string User { get; set; } = "-";
    public string IpAddress { get; set; } = "-";
    public string Action { get; set; } = "";
    public string Result { get; set; } = "";
    public string Details { get; set; } = "-";
    public string Hash { get; set; } = "";
    public string RawLine { get; set; } = "";
    public bool IsMalformed { get; set; }
}

public class SecurityLogFilter
{
    public string? User { get; set; }
    public DateTime? FromUtc { get; set; }
    public DateTime? ToUtc { get; set; }
    public string? Action { get; set; }
    public string? Result { get; set; }
}

public class IntegrityIssue
{
    public int LineNumber { get; set; }
    public long? Seq { get; set; }
    public string Reason { get; set; } = "";
    public string? ExpectedHash { get; set; }
    public string? ActualHash { get; set; }
    public bool IsCascade { get; set; }
}

public class IntegrityVerificationResult
{
    public DateTime VerifiedAtUtc { get; set; }
    public string LogFilePath { get; set; } = "";
    public int TotalEntries { get; set; }
    public bool IsIntact => Issues.Count == 0;
    public string? LastValidHash { get; set; }
    public List<IntegrityIssue> Issues { get; set; } = new();
    public int PrimaryIssueCount => Issues.Count(i => !i.IsCascade);
    public int CascadeIssueCount => Issues.Count(i => i.IsCascade);
}

/// <summary>
/// Moduł 3 (wariant 6): dziennik zdarzeń bezpieczeństwa zapisywany w pliku tekstowym (append-only)
/// z ochroną integralności w postaci łańcucha MD5 na końcu każdej linii wpisu:
///   hash_n = MD5(hash_{n-1} + "|" + payload_n)
/// Dane wejściowe są oczyszczane przed zapisem (ochrona przed log injection).
/// </summary>
public class SecurityAuditFileStore
{
    public const string GenesisHash = "00000000000000000000000000000000";
    private const string HashSeparator = " | hash=";
    private static readonly Regex Md5HexRegex = new(@"^[0-9a-fA-F]{32}$", RegexOptions.Compiled);
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly string _fullPath;
    private readonly string _displayPath;

    public SecurityAuditFileStore(IOptions<SecurityAuditOptions> options, IHostEnvironment env)
    {
        var configured = string.IsNullOrWhiteSpace(options.Value.LogFilePath)
            ? "logs/security.log"
            : options.Value.LogFilePath;

        _displayPath = configured;
        _fullPath = Path.IsPathRooted(configured)
            ? configured
            : Path.GetFullPath(Path.Combine(env.ContentRootPath, configured));

        var dir = Path.GetDirectoryName(_fullPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);
    }

    public string FullPath => _fullPath;
    public string DisplayPath => _displayPath;

    /// <summary>
    /// Dopisuje nowy wpis na końcu pliku dziennika (append-only).
    /// Nie istnieje żadna operacja edycji ani usuwania wpisów.
    /// </summary>
    public async Task<SecurityAuditEntry> AppendAsync(
        string action,
        string? user,
        string? ip,
        string result,
        string? details,
        DateTime? timestampUtc = null)
    {
        var now = (timestampUtc ?? DateTime.UtcNow).ToUniversalTime();
        var cleanUser = Sanitize(user, 100);
        var cleanIp = Sanitize(ip, 64);
        var cleanAction = Sanitize(action, 64, "Unknown");
        var cleanResult = result == SecurityEventResults.Success
            ? SecurityEventResults.Success
            : SecurityEventResults.Failure;
        var cleanDetails = Sanitize(details, 500);

        await _gate.WaitAsync();
        try
        {
            var (lastSeq, lastHash) = await ReadTailStateUnsafeAsync();
            var nextSeq = lastSeq + 1;
            var ts = now.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

            var payload = $"{nextSeq} | {ts} | {cleanUser} | {cleanIp} | {cleanAction} | {cleanResult} | {cleanDetails}";
            var hash = ComputeMd5Hex(lastHash + "|" + payload);
            var line = payload + HashSeparator + hash;

            EnsureDirectoryExists();
            await using var fs = new FileStream(_fullPath, FileMode.Append, FileAccess.Write, FileShare.Read);
            await using var sw = new StreamWriter(fs, Utf8NoBom);
            await sw.WriteLineAsync(line);
            await sw.FlushAsync();

            return new SecurityAuditEntry
            {
                LineNumber = (int)nextSeq,
                Seq = nextSeq,
                TimestampUtc = now,
                User = cleanUser,
                IpAddress = cleanIp,
                Action = cleanAction,
                Result = cleanResult,
                Details = cleanDetails,
                Hash = hash,
                RawLine = line
            };
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Odczytuje wpisy z pliku tekstowego i opcjonalnie je filtruje.</summary>
    public async Task<List<SecurityAuditEntry>> QueryAsync(SecurityLogFilter? filter = null, bool newestFirst = true)
    {
        var lines = await ReadAllLinesSafeAsync();
        var entries = new List<SecurityAuditEntry>(lines.Count);

        for (int i = 0; i < lines.Count; i++)
        {
            var entry = ParseLine(lines[i], i + 1);
            if (Matches(entry, filter))
                entries.Add(entry);
        }

        if (newestFirst)
            entries.Reverse();

        return entries;
    }

    /// <summary>
    /// Weryfikuje cały dziennik od pierwszego do ostatniego wpisu, przeliczając łańcuch MD5.
    /// Wykrywa modyfikację, usunięcie, wstawienie i uszkodzenie formatu wpisu.
    /// </summary>
    public async Task<IntegrityVerificationResult> VerifyIntegrityAsync()
    {
        var lines = await ReadAllLinesSafeAsync();
        var result = new IntegrityVerificationResult
        {
            VerifiedAtUtc = DateTime.UtcNow,
            LogFilePath = _displayPath,
            TotalEntries = lines.Count
        };

        string expectedPrevHash = GenesisHash;
        string? prevStoredHash = null;
        long expectedSeq = 1;
        bool chainBroken = false;

        for (int i = 0; i < lines.Count; i++)
        {
            int lineNo = i + 1;
            var line = lines[i];

            if (string.IsNullOrWhiteSpace(line))
            {
                result.Issues.Add(new IntegrityIssue
                {
                    LineNumber = lineNo,
                    Reason = "Pusta linia w pliku dziennika (możliwa ingerencja w plik)."
                });
                chainBroken = true;
                expectedSeq++;
                continue;
            }

            int hashIdx = line.LastIndexOf(HashSeparator, StringComparison.Ordinal);
            if (hashIdx < 0)
            {
                result.Issues.Add(new IntegrityIssue
                {
                    LineNumber = lineNo,
                    Reason = "Uszkodzony format wpisu (brak sekcji '| hash=...' na końcu linii)."
                });
                expectedPrevHash = ComputeMd5Hex(expectedPrevHash + "|" + line);
                prevStoredHash = null;
                chainBroken = true;
                expectedSeq++;
                continue;
            }

            var payload = line[..hashIdx];
            var storedHash = line[(hashIdx + HashSeparator.Length)..].Trim();

            if (!Md5HexRegex.IsMatch(storedHash))
            {
                result.Issues.Add(new IntegrityIssue
                {
                    LineNumber = lineNo,
                    Reason = "Nieprawidłowy format skrótu MD5 na końcu linii.",
                    ActualHash = storedHash
                });
                expectedPrevHash = ComputeMd5Hex(expectedPrevHash + "|" + payload);
                prevStoredHash = null;
                chainBroken = true;
                expectedSeq++;
                continue;
            }

            var parts = payload.Split(" | ");
            long? parsedSeq = parts.Length >= 1 && long.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var s)
                ? s
                : null;

            bool formatOk = parts.Length == 7 && parsedSeq.HasValue;
            bool seqOk = parsedSeq.HasValue && parsedSeq.Value == expectedSeq;

            var computedHash = ComputeMd5Hex(expectedPrevHash + "|" + payload);
            bool hashMatchesExpected = string.Equals(computedHash, storedHash, StringComparison.OrdinalIgnoreCase);

            if (!formatOk)
            {
                result.Issues.Add(new IntegrityIssue
                {
                    LineNumber = lineNo,
                    Seq = parsedSeq,
                    Reason = "Uszkodzona struktura pól wpisu (oczekiwano 7 kolumn przed skrótem MD5).",
                    ExpectedHash = computedHash,
                    ActualHash = storedHash
                });
                chainBroken = true;
            }
            else if (!hashMatchesExpected)
            {
                // Sprawdź, czy ten wpis nadal poprawnie wiąże się ze skrótem zapisanym w poprzedniej linii
                // (oznacza to, że zmieniono wcześniejszy wpis, a tutaj mamy efekt domina łańcucha).
                bool matchesPrevStored = chainBroken && prevStoredHash != null &&
                    string.Equals(ComputeMd5Hex(prevStoredHash + "|" + payload), storedHash, StringComparison.OrdinalIgnoreCase);

                if (matchesPrevStored && seqOk)
                {
                    result.Issues.Add(new IntegrityIssue
                    {
                        LineNumber = lineNo,
                        Seq = parsedSeq,
                        Reason = "Przerwany łańcuch MD5 (efekt domina po wcześniejszej modyfikacji/usunięciu wpisu).",
                        ExpectedHash = computedHash,
                        ActualHash = storedHash,
                        IsCascade = true
                    });
                }
                else if (!seqOk)
                {
                    result.Issues.Add(new IntegrityIssue
                    {
                        LineNumber = lineNo,
                        Seq = parsedSeq,
                        Reason = $"Wykryto usunięcie lub wstawienie wpisu (oczekiwano nr {expectedSeq}, znaleziono nr {parsedSeq}) oraz niezgodność skrótu MD5.",
                        ExpectedHash = computedHash,
                        ActualHash = storedHash
                    });
                    chainBroken = true;
                }
                else
                {
                    result.Issues.Add(new IntegrityIssue
                    {
                        LineNumber = lineNo,
                        Seq = parsedSeq,
                        Reason = "Wykryto modyfikację treści wpisu lub skrótu (niezgodny skrót MD5).",
                        ExpectedHash = computedHash,
                        ActualHash = storedHash
                    });
                    chainBroken = true;
                }
            }
            else if (!seqOk)
            {
                result.Issues.Add(new IntegrityIssue
                {
                    LineNumber = lineNo,
                    Seq = parsedSeq,
                    Reason = $"Niezgodny numer kolejny wpisu (oczekiwano nr {expectedSeq}, znaleziono nr {parsedSeq}).",
                    ExpectedHash = computedHash,
                    ActualHash = storedHash
                });
                chainBroken = true;
            }
            else if (!chainBroken)
            {
                result.LastValidHash = storedHash;
            }

            expectedPrevHash = computedHash;
            prevStoredHash = storedHash;
            expectedSeq = (parsedSeq ?? expectedSeq) + 1;
        }

        if (lines.Count == 0)
            result.LastValidHash = GenesisHash;

        return result;
    }

    /// <summary>Zlicza wpisy z podanego okna czasowego spełniające warunek (używane przez reguły detekcji alertów).</summary>
    public async Task<int> CountRecentAsync(string targetLogin, TimeSpan window, params string[] actions)
    {
        if (string.IsNullOrWhiteSpace(targetLogin)) return 0;
        var cleanLogin = Sanitize(targetLogin, 100);
        var cutoff = DateTime.UtcNow - window;
        var actionSet = new HashSet<string>(actions, StringComparer.OrdinalIgnoreCase);

        var lines = await ReadAllLinesSafeAsync();
        int count = 0;

        // Iterujemy od końca, bo wpisy są dopisywane chronologicznie.
        for (int i = lines.Count - 1; i >= 0; i--)
        {
            var entry = ParseLine(lines[i], i + 1);
            if (entry.IsMalformed) continue;
            if (entry.TimestampUtc < cutoff) break;

            if (actionSet.Contains(entry.Action) &&
                string.Equals(entry.User, cleanLogin, StringComparison.OrdinalIgnoreCase))
            {
                count++;
            }
        }

        return count;
    }

    /// <summary>
    /// Ochrona przed log injection: usuwa znaki nowej linii, znaki sterujące i separator kolumn '|',
    /// dzięki czemu dane od użytkownika nie mogą podrobić kolejnego wpisu ani sekcji hash.
    /// </summary>
    public static string Sanitize(string? value, int maxLength, string fallback = "-")
    {
        if (string.IsNullOrWhiteSpace(value)) return fallback;

        var sb = new StringBuilder(Math.Min(value.Length, maxLength));
        foreach (var ch in value)
        {
            if (ch == '\r' || ch == '\n' || ch == '\t' || char.IsControl(ch))
                sb.Append(' ');
            else if (ch == '|')
                sb.Append('/');
            else
                sb.Append(ch);
        }

        var cleaned = Regex.Replace(sb.ToString().Trim(), @"\s{2,}", " ");
        if (cleaned.Length == 0) return fallback;
        return cleaned.Length > maxLength ? cleaned[..maxLength] : cleaned;
    }

    public static string ComputeMd5Hex(string input)
    {
        var bytes = MD5.HashData(Utf8NoBom.GetBytes(input));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    private async Task<List<string>> ReadAllLinesSafeAsync()
    {
        await _gate.WaitAsync();
        try
        {
            return await ReadAllLinesUnsafeAsync();
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<List<string>> ReadAllLinesUnsafeAsync()
    {
        if (!File.Exists(_fullPath)) return new List<string>();

        var lines = new List<string>();
        await using var fs = new FileStream(_fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var sr = new StreamReader(fs, Utf8NoBom);
        while (await sr.ReadLineAsync() is { } line)
        {
            lines.Add(line);
        }
        return lines;
    }

    private async Task<(long LastSeq, string LastHash)> ReadTailStateUnsafeAsync()
    {
        var lines = await ReadAllLinesUnsafeAsync();
        if (lines.Count == 0) return (0, GenesisHash);

        long maxSeq = lines.Count;
        string lastHash = GenesisHash;

        for (int i = lines.Count - 1; i >= 0; i--)
        {
            var line = lines[i];
            if (string.IsNullOrWhiteSpace(line)) continue;

            var entry = ParseLine(line, i + 1);
            if (entry.Seq > 0) maxSeq = Math.Max(maxSeq, entry.Seq);
            if (!string.IsNullOrWhiteSpace(entry.Hash) && Md5HexRegex.IsMatch(entry.Hash))
            {
                lastHash = entry.Hash;
                break;
            }
            // Jeśli ostatnia linia została uszkodzona ręcznie, oblicz skrót z jej surowej treści,
            // żeby kolejne wpisy nadal zachowały deterministyczny łańcuch.
            lastHash = ComputeMd5Hex(line);
            break;
        }

        return (maxSeq, lastHash);
    }

    private static SecurityAuditEntry ParseLine(string line, int lineNumber)
    {
        var entry = new SecurityAuditEntry
        {
            LineNumber = lineNumber,
            RawLine = line
        };

        int hashIdx = line.LastIndexOf(HashSeparator, StringComparison.Ordinal);
        if (hashIdx < 0)
        {
            entry.IsMalformed = true;
            entry.Action = "USZKODZONY_WPIS";
            entry.Result = SecurityEventResults.Failure;
            entry.Details = line;
            return entry;
        }

        var payload = line[..hashIdx];
        entry.Hash = line[(hashIdx + HashSeparator.Length)..].Trim();

        var parts = payload.Split(" | ");
        if (parts.Length != 7 ||
            !long.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var seq) ||
            !DateTime.TryParse(parts[1], CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var ts))
        {
            entry.IsMalformed = true;
            entry.Action = "USZKODZONY_WPIS";
            entry.Result = SecurityEventResults.Failure;
            entry.Details = payload;
            return entry;
        }

        entry.Seq = seq;
        entry.TimestampUtc = ts;
        entry.User = parts[2];
        entry.IpAddress = parts[3];
        entry.Action = parts[4];
        entry.Result = parts[5];
        entry.Details = parts[6];
        return entry;
    }

    private static bool Matches(SecurityAuditEntry e, SecurityLogFilter? f)
    {
        if (f == null) return true;

        if (!string.IsNullOrWhiteSpace(f.User) &&
            !e.User.Contains(f.User.Trim(), StringComparison.OrdinalIgnoreCase))
            return false;

        if (!string.IsNullOrWhiteSpace(f.Action) &&
            !string.Equals(e.Action, f.Action.Trim(), StringComparison.OrdinalIgnoreCase))
            return false;

        if (!string.IsNullOrWhiteSpace(f.Result) &&
            !string.Equals(e.Result, f.Result.Trim(), StringComparison.OrdinalIgnoreCase))
            return false;

        if (f.FromUtc.HasValue && !e.IsMalformed && e.TimestampUtc < f.FromUtc.Value)
            return false;

        if (f.ToUtc.HasValue && !e.IsMalformed && e.TimestampUtc > f.ToUtc.Value)
            return false;

        return true;
    }

    private void EnsureDirectoryExists()
    {
        var dir = Path.GetDirectoryName(_fullPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);
    }
}
