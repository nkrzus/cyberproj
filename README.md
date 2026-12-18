# Cyberbezpieczeństwo - aplikacja ASP.NET Core MVC (wariant 6)

Projekt przyrostowy: **Moduł 1** (identyfikacja, uwierzytelnianie, autoryzacja), **Moduł 2** (ochrona przed botami,
ruchem automatycznym i wyciekiem danych) oraz **Moduł 3** (monitorowanie, rejestrowanie zdarzeń bezpieczeństwa,
integralność dziennika i wykrywanie incydentów). ASP.NET Core MVC (.NET 10), SQLite + EF Core, bcrypt.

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

## Moduł 3 - monitorowanie i rejestrowanie zdarzeń (wariant 6)

| Element | Realizacja |
|---|---|
| Format dziennika | Plik tekstowy `cyberproj/logs/security.log` (tryb append-only, kodowanie UTF-8, czas w **UTC**). Każda linia zawiera: nr wpisu, czas UTC, użytkownika, adres IP, akcję, wynik (`SUKCES`/`BŁĄD`), opis oraz skrót MD5 na końcu linii. |
| Ochrona przed log injection | Przed zapisem wszystkie pola wejściowe są oczyszczane ze znaków nowej linii (`\r`, `\n`), znaków sterujących oraz separatora `\|`. |
| Integralność (łańcuch MD5) | `hash_n = MD5(hash_{n-1} + "\|" + treść_wpisu_n)`, wpis #1 korzysta ze skrótu początkowego `0000...0000`. Przycisk **Weryfikuj integralność dziennika** w panelu `Zdarzenia` przelicza cały łańcuch i wskazuje dokładny wiersz naruszenia oraz przerwanie łańcucha. |
| Ochrona dziennika | Rejestrowania nie można wyłączyć; aplikacja nie udostępnia edycji ani usuwania wpisów; weryfikacja i eksport dziennika również są logowane. |
| Przeglądarka i eksport | Panel `Zdarzenia` (tylko uprawnienie `audit.view`): filtrowanie po użytkowniku, zakresie dat (UTC), typie zdarzenia i wyniku + eksport do **TXT** i **CSV**. |
| Reguły detekcji alertów | 1) **≥ 5 nieudanych logowań na jedno konto w ciągu 5 minut** (reguła wspólna). 2) **≥ 3 próby logowania na zablokowane konto w ciągu 10 minut** (wariant 6 – dotyczy blokady ręcznej przez admina i czasowej blokady brute-force). |
| Kanał alertu | **Powiadomienie w aplikacji** (czerwony baner na każdej stronie + licznik w pasku nawigacji + sekcja alertów w panelu `Zdarzenia`) oraz wpis `SecurityAlert` w dzienniku zdarzeń. |
| Zadanie dodatkowe: webhook Canarytokens | Endpoint `POST /webhooks/canary?token=<SEKRET>` (lub nagłówek `X-Canary-Webhook-Token`). Odbiera JSON z canarytokens.org, zapisuje zdarzenie `CanaryWebhookReceived` i generuje powiadomienie `Critical` w aplikacji. |

### Konfiguracja webhooka Canarytokens
W trybie `Development` domyślny sekret testowy to `dev-canary-webhook-secret`. Dla prawdziwego tokenu z canarytokens.org ustaw własny sekret w `user-secrets`:
```powershell
dotnet user-secrets set "Canary:WebhookSecret" "TWOJ_LOSOWY_SEKRET"
```
Następnie jako URL webhooka w Canarytokens podaj `https://<twój-adres>/webhooks/canary?token=TWOJ_LOSOWY_SEKRET`.

### Demonstracja wykrywania ingerencji (do sprawozdania)
1. Zaloguj się jako `ADMIN`, przejdź do **Zdarzenia** i kliknij **Weryfikuj integralność dziennika** → wynik: **Dziennik nienaruszony**.
2. Otwórz plik `cyberproj/logs/security.log` w edytorze tekstu i ręcznie zmień jeden znak w wybranym wpisie (albo usuń jedną linię) i zapisz plik.
3. Ponownie kliknij **Weryfikuj integralność dziennika** → wynik: **WYKRYTO INGERENCJĘ W DZIENNIKU!** ze wskazaniem naruszonego wiersza, oczekiwanego i zapisanego skrótu MD5 oraz liczby przerwanych kolejnych wpisów w łańcuchu.

### Test automatyczny Modułu 3
```powershell
# przy uruchomionej aplikacji w trybie Development:
python tools/test_module3.py --url https://localhost:7226 --admin-password "HASŁO_ADMINA"
```
