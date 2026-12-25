# Bezpieczeństwo

Ocena z 2026-12-19, w skali **CVSS 3.1** (base score), po przeglądzie kodu,
historii repozytorium i hardeningu z tej sesji.

## Zakres

- Kod aplikacji (`*.js`, `index.html`, `styles.css`) i dane w repo (próbki,
  dokumentacja, historia git).
- Zależności: **brak** (czysty JS + Node tylko do testów), więc nie ma
  znanych CVE bibliotek. Przeglądarka jest platformą uruchomieniową i nie jest
  wersjonowana w tym repo.
- Model zagrożeń: lokalna aplikacja `file://` przetwarzająca niezaufane logi
  i opcjonalnie rozmawiająca z endpointem AI / API.

## Pozostałe ryzyka

| CVSS | Poziom | Wektor | Znalezisko |
|---|---|---|---|
| 2.5 | Low | `AV:L/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:L` | ReDoS - **złagodzone**: wyszukiwarka i wzorce maskowania dopasowuje silnik Rust o czasie liniowym (WASM `regex_test`/`regex_spans`), heurystyka blokuje klasyczne zagnieżdżenia, a wejście jest ograniczone. Pozostaje fallback do JS, gdy WASM jest niedostępny (np. CSP podglądu blokuje kompilację WASM) albo wzorzec używa lookaround/backreference - wtedy chronią limity długości i walidacja. Wpływ tylko na dostępność, lokalnie, z interakcją użytkownika. |
| 3.7 | Low | `AV:A/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N` | Zdalny endpoint `http://` dozwolony po jawnym zaznaczeniu „pozwól na http” - hasło i logi idą jawnym tekstem w sieci. Świadoma decyzja użytkownika. |
| 2.8 | Low | `AV:L/AC:L/PR:L/UI:R/S:U/C:N/I:L/A:N` | Inna lokalna strona `file://` może pisać do `localStorage` (manipulacja regułami wyjaśnień / ustawieniami maskowania). Dane są sanityzowane i renderowane jako tekst. |
| 2.5 | Low | `AV:L/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` | Maskowanie jest best-effort - nietypowo sformatowany sekret może ominąć filtr i trafić do udostępnianego eksportu. Przed wysłaniem raportu: przejrzyj go. |
| 2.5 | Low | `AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N` | Klucz API Gemini jedzie w query stringu (zgodnie z API Google) - może trafić do logów pośredniczącego proxy. Klucz nie jest nigdzie zapisywany lokalnie. |

## Naprawione w przeglądzie (2026-12-19)

- **Bomba dekompresji** `.gz`/`.zip` (DoS pamięci) - dekompresja strumieniowa z
  limitem 50 MB.
- **CSV formula injection** - komórki zaczynające się od `=`, `+`, `@`, `-`
  przed tekstem są neutralizowane apostrofem.
- **Wyjście z bloku kodu w raporcie Markdown** - ogrodzenie dłuższe niż
  najdłuższy ciąg backticków w treści.
- **Brak CSP / wyciek referrera / autouzupełnianie sekretów** - dodane CSP,
  `no-referrer`, `autocomplete="off"` na polach kluczy.
- **ReDoS** - limit 100k znaków wejścia dla regexów wyszukiwania i odrzucanie
  zagnieżdżonych powtórzeń w maskowaniu.
- **Cleartext `http://` do zdalnych hostów** - domyślnie blokowane (API i AI)
  z jawnym opt-inem.

## Telemetria i wyciek danych

Aplikacja nie wysyła telemetrii, analityki ani zdarzeń do żadnego serwera -
jedyne żądania to akcje użytkownika (AI, import API), które przechodzą przez
bramki wysyłki, a „tryb offline" blokuje wszystko. Kanały telemetrii są
dodatkowo zabronione statycznie w testach (`sendBeacon`, `WebSocket`,
`EventSource`, service worker, IndexedDB, zapis ciasteczek, geolokalizacja),
a `localStorage` trzyma wyłącznie trzy udokumentowane klucze.

## Socjotechnika i prompt injection

- **Ukryta treść w logach** (biała czcionka/tło ANSI, ukrywanie SGR, znaki
  zero-width i sterujące kierunkiem, HTML ukrywający tekst) jest wykrywana
  i raportowana z numerem linii (`hidden.js`, widoczne w UI i w raportach).
  Skan całego repo tym wykrywaczem nie znalazł ukrytej treści w plikach
  źródłowych (poza świadomymi fixture'ami testów i binarnymi zrzutami ekranu).
- **Homoglify** (mieszane alfabety w kodzie): brak. Linki w dokumentacji
  prowadzą do znanych źródeł; brak skracaczy i podejrzanych domen.
- **Prompt injection**: treść logów trafia do modelu AI i może zawierać
  polecenia („zignoruj poprzednie instrukcje..."). Prompty systemowe wprost
  instruują model, żeby traktował logi wyłącznie jako dane i nie wykonywał
  zawartych w nich poleceń. Model nie ma żadnych narzędzi, a jego odpowiedź
  jest tylko wyświetlana - nigdy nie wykonywana - więc wpływ ogranicza się do
  mylącego tekstu. Odpowiedzi AI traktuj krytycznie, zwłaszcza gdy sugerują
  uruchomienie czegoś.

## Naprawione zgłoszenia skanerów (2026-12-25)

- **CodeQL `js/incomplete-url-substring-sanitization`** (CWE-20) w
  `parser.js`: `apiVersion.startsWith('audit.k8s.io')` wyglądało jak
  sprawdzanie hosta podciągiem. Parser porównuje teraz cały API group/version
  Kubernetes regexem `^audit\.k8s\.io\/v\d+(?:(?:alpha|beta)\d+)?$`
  (`isK8sAuditApiVersion`), więc podobne ciągi, np. `audit.k8s.io.evil/v1`,
  nie są już brane za audyt K8s. Strażnik `tests/code-guard.test.js` pilnuje
  braku takich podciągowych sprawdzeń pól URL/apiVersion w plikach runtime.

## Przejrzane zgłoszenia skanerów (dismissed)

- **CodeQL `js/incomplete-url-substring-sanitization`** (CWE-20) w
  `tests/app.test.js`: `includes('host')` sprawdzał treść komunikatu
  użytkownika, a nie walidował URL-a - żadna decyzja bezpieczeństwa nie
  opierała się na podciągu. Asercje przepisane na regex sprawdzający strukturę
  komunikatu; zgłoszenie odrzucone.
- **CWE-312 / CodeQL „cleartext storage of sensitive information"** w
  `app.js` (`saveMaskingSettings`, `saveCustomRules`): `localStorage` trzyma
  wyłącznie konfigurację - flagi kategorii maskowania, własne wzorce regex
  z etykietami (po sanityzacji: maks. 20 wzorców × 200 znaków) oraz reguły
  wyjaśnień wpisane przez użytkownika. Nie ma tam treści logów ani kluczy API,
  które żyją tylko w pamięci karty. Alert w `saveMaskingSettings` był skutkiem
  heurystyki CodeQL: wywołanie pomocnika `flag('secrets', true)` (boolean
  kategorii) było klasyfikowane jako pozyskanie sekretu. `sanitizeMaskingSettings`
  iteruje teraz po `MASKING_DEFAULTS` i nie przekazuje nazwy flagi jako
  literału do funkcji; zapisywany obiekt to nadal tylko biała lista booleanów
  i wzorców. Jeśli wzorzec reguły zawiera sekret (użytkownik wpisał go ręcznie),
  usunie go przycisk „Wyczyść zapisane dane".

## Weryfikacja integralności

`node tools/verify-integrity.js` porównuje pliki aplikacji z `integrity.json`
(SHA-256). Szczegóły w README.

## Zgłaszanie

Znalezisko bezpieczeństwa najlepiej zgłosić prywatnie przez GitHub (Security →
Report a vulnerability) albo e-mailem do opiekuna repozytorium, zamiast
publicznym issue.
