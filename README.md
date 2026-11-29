# Cyberbezpieczeństwo - aplikacja ASP.NET Core MVC (wariant 6)

Projekt przyrostowy: **Moduł 1** (identyfikacja, uwierzytelnianie, autoryzacja) i **Moduł 2** (ochrona przed botami,
ruchem automatycznym i wyciekiem danych). ASP.NET Core MVC (.NET 10), SQLite + EF Core, bcrypt.

## Uruchomienie
```powershell
cd cyberproj                      # folder z plikiem .csproj
dotnet add package Microsoft.EntityFrameworkCore.Sqlite --version "10.*"
dotnet add package BCrypt.Net-Next
dotnet run --launch-profile https
```
Przy pierwszym starcie baza `app.db` tworzy się sama, a hasła jednorazowe kont (ADMIN + 7 użytkowników testowych)
są wypisywane jednorazowo w konsoli. Zmiana schematu bazy = usuń `app.db` i uruchom ponownie.

## Moduł 1 - skrót (wariant 6)
- hasło min. 15 znaków, opcjonalna fraza hasłowa (min. 3 słowa), hasło jednorazowe 12 znaków ważne 48 h
- role: Administrator (konto ADMIN), Kierownik, Redaktor, Czytelnik; RBAC sprawdzane po stronie serwera, HTTP 403
- bcrypt, sesje po stronie serwera, wygasanie po bezczynności, ochrona CSRF

## Moduł 2 - zabezpieczenia przed botami

| Zabezpieczenie | Gdzie / jak działa |
|---|---|
| Limit błędnych logowań | Admin ustala liczbę prób (Ustawienia). Po przekroczeniu konto jest blokowane na 15 min, ekran logowania pokazuje odliczanie (HTTP 429, `Retry-After`). Licznik działa też dla nieistniejących loginów, więc komunikat nie zdradza, czy konto istnieje. |
| Limit z adresu IP (dodatkowe) | Osobny limit błędnych prób z jednego IP niezależnie od loginu - ochrona przed password spraying. |
| CAPTCHA przy logowaniu | Cloudflare Turnstile (gotowe rozwiązanie, więc wariant indywidualny pominięty). Token jest weryfikowany po stronie serwera (`siteverify`), jest jednorazowy i ważny 300 s. Brak tokenu = odrzucenie bez wywołania API. |
| CAPTCHA przy zmianie hasła | Ten sam mechanizm na formularzach zmiany hasła; żądanie bez poprawnego tokenu dostaje HTTP 400. |
| Pułapka na boty | Ukryte pole `Website` w formularzu logowania. Wypełnienie = bot; odpowiedź wygląda jak zwykły błąd logowania, a zdarzenie trafia do dziennika. |
| Canarytoken 1: konto-pułapka | Loginy `admin.backup`, `administrator`, `backup.admin` nie istnieją dla ludzi. Próba logowania wywołuje token **Web bug (URL)** i wysyła alert e-mail. |
| Canarytoken 2: DNS | Plik-wabik `/backup/db-credentials.txt` (i `/.env`), wskazany w `robots.txt`, zawiera host będący tokenem **DNS**. Użycie hosta = alert e-mail. |
| Dziennik zdarzeń | Panel `Zdarzenia` (tylko Administrator): logowania, blokady, CAPTCHA, honeypot, honeytoken, aktywne blokady. |

### Konfiguracja (klucze nie trafiają do repozytorium)
`appsettings.json` zawiera publiczne klucze **testowe** Turnstile (zawsze przepuszczają). Prawdziwe wartości:
```powershell
dotnet user-secrets init
dotnet user-secrets set "Captcha:SiteKey"   "TWÓJ_SITE_KEY"
dotnet user-secrets set "Captcha:SecretKey" "TWÓJ_SECRET_KEY"
dotnet user-secrets set "Canary:WebBugUrl"  "URL_TOKENU_WEB_BUG"
dotnet user-secrets set "Canary:DnsHost"    "HOST_TOKENU_DNS"
```
Obsługiwani dostawcy (`Captcha:Provider`): `Turnstile` (domyślnie), `HCaptcha`, `ReCaptcha` (klasyczna v2).

### Test bota
```powershell
# aplikacja na kluczach testowych (CAPTCHA przepuszcza token XXXX.DUMMY.TOKEN.XXXX):
dotnet run --launch-profile https -- --Captcha:SiteKey=1x00000000000000000000AA --Captcha:SecretKey=1x0000000000000000000000000000000AA
# w drugim oknie, z katalogu głównego repozytorium:
python tools/bot_test.py --url https://localhost:7226 --user ADMIN --password "TWOJE HASŁO"
```
Skrypt wypisuje zestawienie, które zabezpieczenia zadziałały. Testy wykonujemy wyłącznie na własnej aplikacji.
