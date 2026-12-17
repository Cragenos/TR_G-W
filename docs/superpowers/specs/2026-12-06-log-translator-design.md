# Translator logów Graylog / Wazuh - projekt

Data: 2026-12-06
Status: do zatwierdzenia

## Po co to jest (intencja)

Użytkownik ma surowe logi z Grayloga i Wazuh pełne technicznych wyrażeń i chce je
"rozszyfrować" na wersję czytelną dla osoby nietechnicznej, która jasno powie,
**co się dzieje**. Praca na Windows. Narzędzie ma zdejmować z użytkownika obowiązek
rozumienia żargonu (nazw reguł, kodów, pól JSON), a nie udawać pełny SIEM.

## Cele

- Wklejenie surowych logów (jedna lub wiele linii) albo upuszczenie pliku
  (`.log`, `.txt`, `.json`, `.jsonl`).
- Rozpoznanie formatu wpisu: Wazuh alert JSON, Graylog GELF (JSON), Graylog /
  rsyslog plaintext (RFC3164) oraz surowe linie aplikacji. Inne warianty
  (np. Wazuh archive JSON, RFC5424) trafiają do wspólnego trybu degradacyjnego:
  pokazujemy fakty, które da się wyciągnąć, i surową linię. (Moja decyzja:
  pełne rozpoznawanie dla tych wariantów, resztę obsługuje fallback.)
- Wyjaśnienie po polsku: **co się stało**, jak poważne, na jakim hoście, kto/co
  brało udział (użytkownik, adres IP, proces).
- Wizualne rozróżnienie wagi zdarzeń (kolor) i zwijane szczegóły techniczne
  ("pokaż szczegóły" - oryginalne pola i surowa linia).
- Opcjonalne wyjaśnienie przez AI dla wpisów, których reguły nie znają
  (lokalne Ollama lub inne API zgodne z OpenAI). Domyślnie wyłączone.
- Działa bez instalacji i bez internetu w zakresie podstawowym.

## Non-goals

- To nie jest SIEM: brak korelacji między zdarzeniami, brak wykrywania incydentów
  w czasie rzeczywistym.
- Brak bezpośredniego połączenia z API Graylog / Wazuh (na razie).
- Brak historii, bazy danych, kont użytkowników.
- Narzędzie nic nie wysyła samo z siebie i nie zmienia logów.

## Anti-goals (co znaczyłoby porażkę)

- Wyjaśnienie samo jest techniczne - żargon przecieka do tekstu "po ludzku".
- Żeby cokolwiek zobaczyć, trzeba instalować Node/Python i budować projekt.
- Narzędzie zgaduje i nie sygnalizuje, że zgaduje - każdy wpis musi oznaczać
  poziom pewności wyjaśnienia.
- Wysyłanie logów do chmury bez świadomej decyzji użytkownika.

## Ograniczenia

- Windows + przeglądarka. Preferowane zero zależności i zero build stepu.
- Logi mogą zawierać dane wrażliwe (IP, nazwy użytkowników, hasła w komunikatach)
  - dlatego AI tylko za świadomą zgodą, z preferencją dla lokalnego modelu.

## Podejścia rozważane

1. **Reguły offline** - parser i słownik po stronie przeglądarki.
   Plus: prywatność, zero kosztów, zero konfiguracji. Minus: nieznane wzorce
   dostają tylko ogólnikowe wyjaśnienie.
2. **AI do wszystkiego** - każdą linię tłumaczy model językowy.
   Plus: elastyczność. Minus: prywatność, koszt, wymaga modelu; bez niego
   narzędzie nie działa wcale.
3. **Hybryda** - reguły robią rozbiór i sprawdzone wyjaśnienia, AI włącza się
   opcjonalnie tylko dla wpisów nierozpoznanych. **Wybrane.**

## Architektura (decyzje podjęte)

Aplikacja jednostronicowa, bez zależności i bez build stepu:

```
F:\TGZ\
  index.html          # cały UI
  app.js              # logika UI + orkiestracja
  parser.js           # rozpoznawanie formatów -> wspólny obiekt zdarzenia
  explain.js          # reguły i szablony polskich wyjaśnień
  rules.js            # słownik: grupy reguł Wazuh, frazy, poziomy wagi
  ai.js               # opcjonalny klient AI (Ollama / OpenAI-compatible)
  styles.css
  samples/            # przykładowe logi do wypróbowania i testów
  docs/superpowers/specs/  # ten dokument
```

- Otwierane podwójnym klikiem (`file://`) lub - jeśli przeglądarka ograniczy
  wywołania do Ollama - przez dowolny prosty serwer statyczny. UI ma działać
  w obu przypadkach; AI jest funkcją opcjonalną i jej brak nie psuje reszty.
- **Wspólny model zdarzenia** - parser normalizuje każdy format do obiektu:
  `czas, host, źródło (wazuh/graylog/plaintext), użytkownik, adresIP, proces,
  reguła (id/nazwa/grupy), poziom wagi, komunikat, surowa linia`.
- **Bez korelacji między liniami.** Jedna linia logu = jedno zdarzenie (jedna
  karta). Licznik powtórzeń pokazujemy tylko wtedy, gdy sam log go niesie
  (np. pole `firedtimes` w Wazuh). To moja decyzja: prostszy model danych,
  zgodny z non-goals; grupowanie powtarzających się zdarzeń to ewentualne
  przyszłe rozszerzenie.
- **Skala wejścia.** Realistyczne użycie to pliki od setek KB do kilku MB
  (tysiące linii) - obecny `alerts.json` ma ~730 KB i rośnie. Narzędzie
  parsuje porcjami i renderuje karty leniwie, żeby tysiące wpisów nie
  zamuliły przeglądarki. Obsługa plików rzędu setek MB (strumieniowanie,
  Web Worker) to przyszłe rozszerzenie, nie pierwsza wersja. Moja decyzja,
  łatwa do skorygowania.
- **Silnik wyjaśnień** - mapowanie grup reguł Wazuh (np. `authentication_failed`,
  `ssh_brute_force`, `web_scan`) i typowych fraz plaintext (np. `Failed password`,
  `Accepted password`, `Connection refused`) na zdania po polsku. Wazuh: skala
  0-15 mapowana na "informacja / uwaga / ostrzeżenie / poważne / krytyczne",
  Graylog: syslog levels 0-7.
- **Poziom pewności** każdego wyjaśnienia: "pewne" (znana reguła/fraza),
  "prawdopodobne" (wywnioskowane ze słów kluczowych), "nieznane" (tylko fakty).
- **AI (opcjonalnie)** - przycisk "wyjaśnij nieznane przez AI". Konfiguracja:
  adres endpointu (domyślnie `http://localhost:11434/v1`), nazwa modelu,
  opcjonalny klucz API trzymany tylko w pamięci karty przeglądarki. Do modelu
  trafia wyłącznie dana linia (nie cały plik), z widocznym ostrzeżeniem o
  danych wrażliwych. Odpowiedź AI jest oznaczona inaczej niż wyjaśnienie
  regułowe.

## UI (szkic)

```
+--------------------------------------------------------------+
|  Translator logów Graylog / Wazuh          [wklej] [plik]    |
|  +--------------------------------------------------------+  |
|  |  (pole na surowe logi)                                   |  |
|  +--------------------------------------------------------+  |
|  12 zdarzeń  |  3 wymagają uwagi  |  [ ] pokaż tylko ważne   |
+--------------------------------------------------------------+
|  !! KRYTYCZNE  Brute force na SSH na serwer WEB-01             |
|     Ktoś z 10.0.0.5 próbował zgadnąć hasło 18 razy...          |
|     host: WEB-01 · 12:01:44 · pewne          [pokaż szczegóły] |
+--------------------------------------------------------------+
|  i INFORMACJA  Udane logowanie użytkownika admin               |
|     ...
```

Każda karta: nagłówek po ludzku, jedno-dwa zdania kontekstu, kluczowe fakty,
kolor wg wagi, rozwijane szczegóły (pola + surowa linia).

## Testy

- `samples/` z prawdziwymi danymi wyciągniętymi z WSL:
  - `samples/wazuh-alerts.jsonl` - 379 alertów z Wazuh 4.14.11 (Windows
    EventChannel, SCA, rootcheck; poziomy 3-7; 24 różne opisy) - korpus
    dla parsera i słownika,
  - `samples/graylog-server.log` - log serwera Graylog 7.2.3 (plaintext JVM),
  - GELF: indeks wiadomości Grayloga jest obecnie pusty, więc przykład GELF
    będzie syntetyczny.
- Testy obejmują też linie uszkodzone / niepełne.
- Prosty test runner JS (`test.html` lub funkcja w konsoli) sprawdzający, że
  parser daje oczekiwane pola, a znane reguły - oczekiwane wyjaśnienia i wagi.

## Co zostaje do decyzji w trakcie budowy

- Dokładny zestaw reguł i fraz w słowniku (będzie rósł iteracyjnie).
- Lista obsługiwanych modeli/endpointów AI i ich domyślne ustawienia.
- Detale wizualne (kolejność kolumn, filtry, sortowanie).
