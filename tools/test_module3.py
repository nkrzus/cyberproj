#!/usr/bin/env python3
"""
Skrypt weryfikacyjny Modułu 3 (wariant 6) dla aplikacji cyberproj.
Sprawdza lokalnie:
  1. Zapis zdarzeń do pliku tekstowego z łańcuchem MD5 i czasem UTC
  2. Ochronę przed log injection (nowa linia i separator '|' w loginie)
  3. Regułę wspólną: >= 5 nieudanych logowań na jedno konto w 5 min -> alert w aplikacji + wpis w dzienniku
  4. Regułę wariantu 6: >= 3 próby logowania na zablokowane konto w 10 min -> alert w aplikacji + wpis w dzienniku
  5. Zadanie dodatkowe: webhook Canarytokens (odrzucenie błędnego sekretu + przyjęcie poprawnego JSON)
  6. Filtrowanie i eksport dziennika (TXT i CSV) oraz rejestrowanie operacji eksportu i weryfikacji
  7. Weryfikację integralności MD5 przed i po ręcznej modyfikacji pliku (z przywróceniem pliku po teście)

Użycie:
  python tools/test_module3.py --url https://localhost:7226 --admin-password "TWOJE_HASLO_ADMINA"
"""
import argparse
import http.cookiejar
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

DUMMY_TOKEN = "XXXX.DUMMY.TOKEN.XXXX"
TOKEN_RE = re.compile(r'name="__RequestVerificationToken"[^>]*value="([^"]+)"')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def new_session(follow_redirects=False):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    jar = http.cookiejar.CookieJar()
    handlers = [urllib.request.HTTPCookieProcessor(jar), urllib.request.HTTPSHandler(context=ctx)]
    if not follow_redirects:
        handlers.append(NoRedirect())
    return urllib.request.build_opener(*handlers)


def send(opener, url, form=None, json_body=None, headers=None):
    hdrs = {"User-Agent": "cyberproj-module3-test/1.0"}
    if headers:
        hdrs.update(headers)
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode("utf-8")
    elif json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs)
    try:
        r = opener.open(req, timeout=20)
        return r.status, r.headers, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf-8", "replace")


def antiforgery(opener, url):
    status, _, body = send(opener, url)
    m = TOKEN_RE.search(body)
    if not m:
        raise RuntimeError(f"Brak tokenu antyforgery na {url} (HTTP {status}).")
    return m.group(1)


def login_attempt(base, opener, login, password):
    tok = antiforgery(opener, base + "/Account/Login")
    form = {
        "__RequestVerificationToken": tok,
        "Login": login,
        "Password": password,
        "Website": "",
        "cf-turnstile-response": DUMMY_TOKEN,
    }
    return send(opener, base + "/Account/Login", form=form)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default="https://localhost:7226")
    ap.add_argument("--admin-user", default="ADMIN")
    ap.add_argument("--admin-password", required=True)
    ap.add_argument("--webhook-secret", default="dev-canary-webhook-secret")
    ap.add_argument("--log-file", default=os.path.join("cyberproj", "logs", "security.log"))
    args = ap.parse_args()

    base = args.url.rstrip("/")
    results = []

    def check(nr, name, ok, detail):
        results.append((nr, name, ok, detail))
        print(f"[{'OK ' if ok else 'XX '}] {nr}. {name}: {detail}")

    # 1. Ochrona przed log injection
    inject_login = "baduser\n9999 | 2026-01-01T00:00:00.000Z | ADMIN | 127.0.0.1 | LoginSuccess | SUKCES | fake | hash=00000000000000000000000000000000"
    login_attempt(base, new_session(), inject_login, "wrong-password-test")
    lines_after_inj = open(args.log_file, "r", encoding="utf-8").read().splitlines() if os.path.exists(args.log_file) else []
    fake_injected = any(l.startswith("9999 | ") for l in lines_after_inj)
    check(1, "Ochrona przed log injection", not fake_injected and len(lines_after_inj) > 0,
          "Wstrzyknięta linia zneutralizowana (brak podrobionego wpisu #9999)" if not fake_injected else "WYKRYTO LOG INJECTION!")

    # 2. Reguła wspólna: >= 5 nieudanych logowań w 5 min + 3. Reguła wariantu 6: >= 3 próby na zablokowane konto w 10 min
    target = "test.alert.target"
    for i in range(5):
        login_attempt(base, new_session(), target, f"zlehaslo{i}")
    # Teraz konto jest zablokowane czasowo (domyślny limit = 5); wykonujemy 3 próby na zablokowane konto:
    for i in range(3):
        login_attempt(base, new_session(), target, f"zablokowane{i}")

    log_text = open(args.log_file, "r", encoding="utf-8").read()
    has_rule1 = "FAILED_LOGINS_5_IN_5M" in log_text
    has_rule2 = "BLOCKED_ACCOUNT_3_IN_10M" in log_text
    has_no_passwords = "zlehaslo0" not in log_text and "zablokowane0" not in log_text and args.admin_password not in log_text
    check(2, "Reguła wspólna (>= 5 nieudanych logowań w 5 min)", has_rule1,
          "Alert FAILED_LOGINS_5_IN_5M zapisany w dzienniku" if has_rule1 else "Brak alertu FAILED_LOGINS_5_IN_5M")
    check(3, "Reguła wariantu 6 (>= 3 próby na zablokowane konto w 10 min)", has_rule2,
          "Alert BLOCKED_ACCOUNT_3_IN_10M zapisany w dzienniku" if has_rule2 else "Brak alertu BLOCKED_ACCOUNT_3_IN_10M")
    check(4, "Brak haseł w dzienniku zdarzeń", has_no_passwords,
          "Żadne z testowych haseł nie pojawiło się w pliku logów" if has_no_passwords else "WYCIEK HASŁA W LOGU!")

    # 5. Webhook Canarytokens (błędny i poprawny sekret)
    st_bad, _, _ = send(new_session(), f"{base}/webhooks/canary?token=zle-haslo", json_body={"channel": "DNS", "memo": "test"})
    st_ok, _, body_ok = send(
        new_session(),
        f"{base}/webhooks/canary?token={urllib.parse.quote(args.webhook_secret)}",
        json_body={
            "channel": "DNS",
            "memo": "Testowy token DNS z pliku-wabika",
            "src_ip": "198.51.100.42",
            "token": "demo-canary-token-123",
            "time": "2026-12-13 10:30:00 (UTC)"
        },
    )
    check(5, "Webhook Canarytokens (zadanie dodatkowe)", st_bad == 401 and st_ok == 200 and '"received"' in body_ok,
          f"Błędny token -> HTTP {st_bad}, poprawny token -> HTTP {st_ok}")

    # 6. Logowanie ADMINA, podgląd banera powiadomień, filtrowanie i eksport
    admin_op = new_session(follow_redirects=False)
    st_login, _, _ = login_attempt(base, admin_op, args.admin_user, args.admin_password)
    if st_login != 302:
        check(6, "Logowanie administratora", False, f"HTTP {st_login} – sprawdź --admin-password")
        return 1

    st_sec, _, sec_html = send(admin_op, f"{base}/Security")
    has_banner = "Powiadomienie bezpieczeństwa" in sec_html
    check(6, "Powiadomienia o alertach w aplikacji (baner + panel)", st_sec == 200 and has_banner,
          "Baner powiadomień widoczny w aplikacji" if has_banner else f"HTTP {st_sec}, brak banera")

    st_filt, _, filt_html = send(admin_op, f"{base}/Security?user={target}&actionType=BlockedAccountLoginAttempt")
    check(7, "Filtrowanie logów (użytkownik + typ zdarzenia)",
          st_filt == 200 and "BlockedAccountLoginAttempt" in filt_html,
          f"HTTP {st_filt}")

    st_txt, hdr_txt, txt_body = send(admin_op, f"{base}/Security/Export?format=txt")
    st_csv, hdr_csv, csv_body = send(admin_op, f"{base}/Security/Export?format=csv")
    check(8, "Eksport dziennika (TXT i CSV)",
          st_txt == 200 and " | hash=" in txt_body and st_csv == 200 and "SkrotMD5" in csv_body,
          f"TXT HTTP {st_txt} ({len(txt_body)} B), CSV HTTP {st_csv} ({len(csv_body)} B)")

    # 9. Weryfikacja integralności PRZED ingerencją
    verify_tok = antiforgery(admin_op, f"{base}/Security")
    st_v1, _, v1_html = send(admin_op, f"{base}/Security/Verify", form={"__RequestVerificationToken": verify_tok})
    intact_before = st_v1 == 200 and "Dziennik nienaruszony" in v1_html
    check(9, "Weryfikacja integralności MD5 (przed ingerencją)", intact_before,
          "Wynik: Dziennik nienaruszony" if intact_before else f"HTTP {st_v1}, niespodziewany wynik")

    # 10. Weryfikacja integralności PO ręcznej modyfikacji wpisu (z przywróceniem pliku!)
    original_content = open(args.log_file, "r", encoding="utf-8").read()
    try:
        orig_lines = original_content.splitlines()
        tampered = list(orig_lines)
        tampered[0] = tampered[0].replace(" | BŁĄD | ", " | SUKCES | ", 1) if " | BŁĄD | " in tampered[0] else tampered[0].replace(" | SUKCES | ", " | BŁĄD | ", 1)
        with open(args.log_file, "w", encoding="utf-8") as f:
            f.write("\n".join(tampered) + "\n")

        verify_tok2 = antiforgery(admin_op, f"{base}/Security")
        st_v2, _, v2_html = send(admin_op, f"{base}/Security/Verify", form={"__RequestVerificationToken": verify_tok2})
        tamper_detected = st_v2 == 200 and "WYKRYTO INGERENCJĘ W DZIENNIKU!" in v2_html
        check(10, "Wykrycie ręcznej modyfikacji wpisu (łańcuch MD5)", tamper_detected,
              "Wykryto ingerencję w wierszu 1!" if tamper_detected else f"HTTP {st_v2}, NIE wykryto ingerencji!")
    finally:
        with open(args.log_file, "w", encoding="utf-8") as f:
            f.write(original_content)

    # 11. Odmowa dostępu (403) i wylogowanie logowane? (sprawdźmy operacje eksportu i weryfikacji w logu)
    log_after = open(args.log_file, "r", encoding="utf-8").read()
    ops_logged = "AuditLogExported" in log_after and "AuditLogVerified" in log_after
    check(11, "Rejestrowanie operacji na dzienniku (eksport i weryfikacja)", ops_logged,
          "AuditLogExported i AuditLogVerified obecne w dzienniku" if ops_logged else "Brak wpisów operacji na dzienniku")

    print("\n" + "=" * 85)
    passed = sum(1 for _, _, ok, _ in results if ok)
    print(f"Podsumowanie: {passed}/{len(results)} testów zaliczonych.")
    print("=" * 85)
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
