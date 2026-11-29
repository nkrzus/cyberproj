#!/usr/bin/env python3
"""
Skrypt testowy modułu 2 - symulacja bota atakującego WŁASNĄ aplikację (cyberproj).
Używa tylko biblioteki standardowej Pythona. NIE kieruj go na cudze systemy - to może być przestępstwo.

Wymagania:
  * aplikacja uruchomiona w trybie Development (profil https) - wtedy odpowiada nagłówkiem X-Debug-Reason,
  * scenariusze 3, 5, 6 i 7 wymagają, by aplikacja działała na KLUCZACH TESTOWYCH Turnstile (zawsze przepuszczają
    token XXXX.DUMMY.TOKEN.XXXX), czyli:  dotnet run --launch-profile https -- --Captcha:SiteKey=1x00000000000000000000AA --Captcha:SecretKey=1x0000000000000000000000000000000AA
    (przy prawdziwych kluczach bot jest zatrzymywany przez CAPTCHA już w scenariuszu 1 - to też wynik testu).

Użycie:
  python tools/bot_test.py --url https://localhost:7226 [--user ADMIN --password "twoje hasło"] [--provider turnstile]
"""
import argparse
import http.cookiejar
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

DUMMY_TOKEN = "XXXX.DUMMY.TOKEN.XXXX"
CAPTCHA_FIELDS = {"turnstile": "cf-turnstile-response", "hcaptcha": "h-captcha-response", "recaptcha": "g-recaptcha-response"}
TOKEN_RE = re.compile(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # chcemy zobaczyć 302 (udane logowanie), a nie podążać za nim


def new_session():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False          # certyfikat deweloperski localhost
    ctx.verify_mode = ssl.CERT_NONE
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler(context=ctx), NoRedirect())


def send(opener, url, form=None):
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "cyberproj-bot-test/1.0"})
    try:
        r = opener.open(req, timeout=20)
        return r.status, r.headers, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf-8", "replace")


def antiforgery(opener, url):
    status, _, body = send(opener, url)
    m = TOKEN_RE.search(body)
    if not m:
        raise RuntimeError(f"Brak tokenu antyforgery na {url} (HTTP {status}). Czy aplikacja działa pod tym adresem?")
    return m.group(1)


class Bot:
    def __init__(self, base, captcha_field):
        self.base = base.rstrip("/")
        self.field = captcha_field

    def login(self, opener, login, password, captcha=DUMMY_TOKEN, honeypot=""):
        token = antiforgery(opener, self.base + "/Account/Login")
        form = {"__RequestVerificationToken": token, "Login": login, "Password": password,
                "Website": honeypot, self.field: captcha}
        status, hdr, _ = send(opener, self.base + "/Account/Login", form)
        reason = hdr.get("X-Debug-Reason") or ("ok" if status == 302 else "?")
        return status, reason, hdr.get("Retry-After")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="https://localhost:7226")
    ap.add_argument("--provider", default="turnstile", choices=CAPTCHA_FIELDS.keys())
    ap.add_argument("--user", help="poprawny login (do scenariusza zmiany hasła bez tokenu)")
    ap.add_argument("--password", help="poprawne hasło tego użytkownika")
    ap.add_argument("--target", default="maria.dabrowska", help="konto atakowane brute-force")
    args = ap.parse_args()

    bot = Bot(args.url, CAPTCHA_FIELDS[args.provider])
    results = []  # (nr, scenariusz, oczekiwana obrona, obserwowany wynik, zaliczone)

    def record(nr, name, defense, observed, ok):
        results.append((nr, name, defense, observed, ok))
        print(f"[{'OK ' if ok else 'XX '}] {nr}. {name}: {observed}")

    try:
        # 1. Bot nie rozwiązuje CAPTCHA (pusty token)
        s, r, _ = bot.login(new_session(), "ADMIN", "cokolwiek", captcha="")
        record(1, "Bot bez tokenu CAPTCHA", "CAPTCHA", f"HTTP {s}, powód: {r}", r == "captcha" and s == 400)

        # 2. Bot wypełnia ukryte pole (honeypot)
        s, r, _ = bot.login(new_session(), "ADMIN", "cokolwiek", honeypot="http://spam.example")
        record(2, "Bot wypełnia ukryte pole formularza", "Pułapka na boty (honeypot)", f"HTTP {s}, powód: {r}", r == "honeypot")

        # 3. Użycie konta-pułapki
        s, r, _ = bot.login(new_session(), "admin.backup", "Admin123!")
        record(3, "Logowanie na konto-pułapkę admin.backup", "Honeytoken (alert Canarytokens e-mail)",
               f"HTTP {s}, powód: {r}  -> sprawdź skrzynkę e-mail", r == "honeytoken")

        # 4. Pobranie pliku-wabika
        status, _, body = send(new_session(), args.url.rstrip("/") + "/backup/db-credentials.txt")
        record(4, "Pobranie pliku-wabika /backup/db-credentials.txt", "Honeyfile (zdarzenie w panelu + token DNS)",
               f"HTTP {status}, DB_HOST w pliku: {'DB_HOST=' in body}", status == 200 and "DB_HOST=" in body)

        # 5. Zmiana hasła bez tokenu CAPTCHA (wymaga poprawnych danych konta)
        if args.user and args.password:
            op = new_session()
            s, r, _ = bot.login(op, args.user, args.password)
            if s != 302:
                record(5, "Zmiana hasła bez tokenu CAPTCHA", "reCAPTCHA/Turnstile przy zmianie hasła",
                       f"nie udało się zalogować ({r}) - sprawdź --user/--password", False)
            else:
                tok = antiforgery(op, args.url.rstrip("/") + "/Account/ChangePassword")
                form = {"__RequestVerificationToken": tok, "OldPassword": args.password,
                        "NewPassword": "losowe-nowe-haslo-bota", "ConfirmPassword": "losowe-nowe-haslo-bota"}
                s, hdr, _ = send(op, args.url.rstrip("/") + "/Account/ChangePassword", form)
                r = hdr.get("X-Debug-Reason", "?")
                record(5, "Zmiana hasła bez tokenu CAPTCHA", "reCAPTCHA/Turnstile przy zmianie hasła",
                       f"HTTP {s}, powód: {r}", s == 400 and r == "captcha")
        else:
            print("[--] 5. Zmiana hasła bez tokenu: pominięto (podaj --user i --password)")

        # 6. Brute force na jedno konto
        passwords = ["123456", "password", "qwerty", "admin123", "letmein", "Zima2026!", "welcome1", "monkey", "dragon", "abc123"]
        op = new_session()
        locked_after, retry, last_reason = None, None, "?"
        for i, pw in enumerate(passwords, start=1):
            s, r, ra = bot.login(op, args.target, pw)
            last_reason = r
            if r == "login-locked":
                locked_after, retry = i, ra
                break
            if r == "captcha":
                break
        if last_reason == "captcha":
            record(6, f"Brute force na konto {args.target}", "Limit prób + blokada 15 min",
                   "zatrzymany przez CAPTCHA (uruchom aplikację na kluczach testowych)", False)
        else:
            record(6, f"Brute force na konto {args.target}", "Limit prób + blokada 15 min",
                   f"HTTP 429 po {locked_after} próbach, Retry-After={retry}s" if locked_after else "brak blokady!",
                   locked_after is not None)

        # 7. Password spraying: jedno hasło, wiele loginów
        op = new_session()
        logins = [f"user{n:02d}" for n in range(1, 41)]
        ip_locked_after, last_reason = None, "?"
        for i, lg in enumerate(logins, start=1):
            s, r, ra = bot.login(op, lg, "Zima2026!Zima2026!")
            last_reason = r
            if r == "ip-locked":
                ip_locked_after = i
                break
            if r == "captcha":
                break
        if last_reason == "captcha":
            record(7, "Password spraying (jedno hasło, wiele loginów)", "Limit prób z adresu IP",
                   "zatrzymany przez CAPTCHA (uruchom aplikację na kluczach testowych)", False)
        else:
            record(7, "Password spraying (jedno hasło, wiele loginów)", "Limit prób z adresu IP",
                   f"HTTP 429 po {ip_locked_after} próbach z tego IP" if ip_locked_after else "brak blokady IP!",
                   ip_locked_after is not None)

    except (urllib.error.URLError, RuntimeError) as e:
        print(f"\nBŁĄD: {e}")
        return 2

    print("\n" + "=" * 100)
    print(f"{'Nr':<3} {'Scenariusz':<48} {'Zabezpieczenie':<40} Wynik")
    print("-" * 100)
    for nr, name, defense, observed, ok in results:
        print(f"{nr:<3} {name[:47]:<48} {defense[:39]:<40} {'ZADZIAŁAŁO' if ok else 'NIE'}")
    print("=" * 100)
    print("Po teście adres IP może być zablokowany na 15 min. Zrestartuj aplikację (Development czyści blokady)")
    print("albo zaloguj się innym adresem i użyj Zdarzenia -> Wyczyść blokady.")
    return 0 if all(r[4] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
