# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/pl/1.1.0/).
Wersjonowanie: [Semantic Versioning](https://semver.org/lang/pl/).

Wcześniejsza historia projektu nie była wersjonowana tagami - poniższa wersja
opisuje stan pierwszego wydania.

## [1.1.0] - 2026-12-21

### Dodano
- **Typecheck JSDoc** całego kodu (`jsconfig.json`, `types/`, `npx tsc`) - bez zmian
  w działaniu aplikacji; workflow **GitHub Actions** (testy + typecheck +
  integralność) i badge CI.
- **„Zapytaj o logi”** - wolny tekst pytania do AI ze skrótem zdarzeń i incydentów,
  z historią pytań per plik (tylko w pamięci) i **twardym wyłącznikiem** wysyłki.
- **Nowe formaty**: Suricata EVE JSON, Kubernetes audit, AWS CloudTrail,
  Apache error log, Zeek TSV, Envoy access log (wszystkie z regułami wyjaśnień).
- **Podgląd maskowania** na żywo w panelu.
- **Chunkowane parsowanie** dużych logów - strona nie zamarza.
- **Leniwe budowanie szczegółów karty** (mniejszy DOM przy setkach kart).
- **Próbki logów wszystkich formatów** + strażnik pilnujący ich źródeł.
- **README po angielsku** (`README.en.md`), sekcja o pakiecie offline, wersja
  aplikacji w nagłówku.

### Naprawiono
- Nieaktualne wyniki po nałożeniu się parsowania (token generacji), ożywianie
  wyczyszczonego logu przez trwający parse.
- Pytania AI nie unieważniane ze stanem AI (stara maska, powracająca historia).
- Lepki stan Zeek (pochłanianie komentarzy `#` i obcych linii z tabulatorami).
- Wyjątek w wierszu Zeek z niepoprawną datą, mnożenie listenerów podglądu.
- `detectFormat` dla Apache wymaga poprawnej daty.
- Drobne: nieaktualne JSDoc, przypięta wersja TypeScript w CI, etykiety historii
  po zmianie języka.

## [1.0.0] - 2026-12-21

### Dodano
- Tłumaczenie logów na czytelne wyjaśnienia PL/EN (Wazuh, GELF, Graylog
  server, syslog/RFC3164, Apache/nginx access log, dowolny JSON w tym Docker,
  journald i winlogbeat, Stormshield/Fortinet/iptables KV, Netgear i podobne
  routery, Cisco ASA i przełączniki, UFW/zapora hosta, CRI, nginx error,
  PostgreSQL, MySQL, HAProxy, Windows Event Log XML).
- Wyszukiwarka: słowa, frazy, wykluczenia, pola, wyrażenia regularne,
  podświetlanie trafień.
- Filtry: chipy wag/hostów/źródeł, zakres czasu (także kliknięciem słupka
  wykresu), sortowanie, przełącznik grupowania powtórzeń, pivot po faktach
  w karcie.
- Statystyki: wykres zdarzeń w czasie, najaktywniejsze hosty, incydenty
  (brute force, udany atak po nieudanych próbach).
- Maskowanie danych wrażliwych: hasła, tokeny, e-maile, IP, karty
  (Luhn), PESEL, IBAN (sumy kontrolne), własne wzorce; numerowane placeholdery.
- Eksport raportów: Markdown, CSV, JSON, HTML, przefiltrowane linie, wydruk/PDF
  - z sekcją incydentów; porównanie z drugim plikiem.
- Import z plików (`.log`, `.txt`, `.json`, `.jsonl`, `.gz`, `.zip`, ZIP64)
  i z API Graylog / Wazuh indexer (stronicowanie, limit czasu, anulowanie).
- Opcjonalne AI (OpenAI-compatible, Gemini): streaming, ponawianie,
  anulowanie, podsumowanie całości z incydentami.
- Własne reguły wyjaśnień z importem/eksportem.
- Pełny interfejs PL/EN.

### Bezpieczeństwo
- Treść logów renderowana wyłącznie jako tekst, CSP, `no-referrer`,
  brak `eval`.
- Limity dekompresji (bomb gz/zip), limity wejścia regexów i odrzucanie
  katastroficznych wzorców, dopasowania regex w WASM (Rust `regex`,
  czas liniowy).
- `http://` do zdalnych hostów blokowany domyślnie (opt-in).
- Klucz API i logi wyłącznie w pamięci; `localStorage` trzyma tylko motyw,
  reguły i ustawienia maskowania.
- Ostrzeżenia przed wysłaniem do AI i przed niezamaskowanym eksportem;
  jedno-klikowe „Włącz wszystkie kategorie”.
- Manifest integralności (SHA-256) + guard w testach, strażnicy sekretów
  i publicznych adresów IP w repo, statyczny guard niebezpiecznych konstrukcji.

### Testy
- 253 testy w Node (bez zależności) + smoke w przeglądarce przy każdej zmianie.
