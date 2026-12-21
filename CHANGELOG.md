# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/pl/1.1.0/).
Wersjonowanie: [Semantic Versioning](https://semver.org/lang/pl/).

Wcześniejsza historia projektu nie była wersjonowana tagami - poniższa wersja
opisuje stan pierwszego wydania.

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
