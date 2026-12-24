# Translator logów

> English version: [README.en.md](README.en.md)

![CI](https://github.com/Cragenos/TR_G-W/actions/workflows/ci.yml/badge.svg)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Cragenos/TR_G-W/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Cragenos/TR_G-W)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18640/badge)](https://www.bestpractices.dev/en/projects/18640)

Lokalna aplikacja webowa (jeden folder plików, bez instalacji i zależności),
która zamienia surowe logi z Grayloga, Wazucha, zapór, routerów i systemów na
czytelne wyjaśnienia po polsku lub angielsku - co się stało, jak poważne i gdzie.
Dla osób, które nie chcą (lub nie muszą) rozumieć technicznego żargonu.
Logi zostają na Twoim komputerze: nic nie jest nigdzie wysyłane, chyba że sam
włączysz AI.

## Zrzuty ekranu

![Widok główny](docs/screenshots/app-overview-pl.png)

![Karty zdarzeń](docs/screenshots/app-cards-pl.png)

![Maskowanie danych wrażliwych (EN)](docs/screenshots/masking-panel-en.png)

## Jak uruchomić

Nie trzeba nic instalować: otwórz `index.html` w przeglądarce. Aplikacja działa
w całości na Twoim komputerze, na Windows, macOS i Linuksie:

| System | Otwarcie aplikacji |
|---|---|
| Windows | podwójne kliknięcie albo `start index.html` |
| macOS | podwójne kliknięcie albo `open index.html` |
| Linux | podwójne kliknięcie albo `xdg-open index.html` |

Kod nie ma żadnych zależności od systemu - te same pliki działają wszędzie,
a testy uruchomisz na każdym OS z Node.js 18+ (`node tests/run.js`).

Do opcjonalnych funkcji AI potrzebny jest model - np. lokalnie
[Ollama](https://ollama.com) (`ollama serve`, domyślny endpoint
`http://localhost:11434/v1`), dowolny serwer zgodny z API OpenAI, **ChatGPT**
(OpenAI), **Google Gemini** albo **Claude** (Anthropic) - dostawcę wybierasz
w panelu „Ustawienia AI", a klucz API wpisujesz w polu „Klucz API".

> **Uwaga przy AI:** gdy strona jest otwarta bezpośrednio z dysku (`file://`),
> przeglądarka może blokować połączenie z lokalnym modelem (CORS). Wtedy
> uruchom dowolny prosty serwer statyczny w katalogu projektu (np.
> `python -m http.server` w WSL albo `npx serve`) i otwórz aplikację pod
> `http://localhost:...`. Podstawowe funkcje działają zawsze, bez serwera.

### Połączenie z lokalną Ollamą (CORS)

Ollama domyślnie przyjmuje żądania z `http://localhost:*`, ale odrzuca origin
`null`, którym jest strona otwarta z `file://`. Dwie drogi:

1. **Najprościej - otwórz aplikację przez HTTP** (origin `http://localhost:8000`
   jest domyślnie dozwolony):
   ```
   python -m http.server 8000
   ```
   potem `http://localhost:8000/index.html`, endpoint AI
   `http://localhost:11434/v1`.

2. **Albo zezwól Ollamie na dowolne pochodzenie** i zrestartuj ją. Strony
   otwarte z dysku wysyłają `Origin: null`, a Ollama odrzuca wartość `null`
   (kończy się błędem `panic: bad origin`) - działa `*`:

   Windows (PowerShell - na czas sesji):
   ```
   $env:OLLAMA_ORIGINS = "*"
   ollama serve
   ```
   albo na stałe dla użytkownika (potem uruchom Ollamę ponownie):
   ```
   [Environment]::SetEnvironmentVariable('OLLAMA_ORIGINS','*','User')
   ```
   macOS / Linux:
   ```
   OLLAMA_ORIGINS="*" ollama serve
   ```

   `*` zezwala na żądania z każdej strony - ustawiaj to tylko na komputerze,
   z którego sam korzystasz. Sprawdzone: po `OLLAMA_ORIGINS=*` aplikacja
   otwarta z `file://` łączy się z modelem poprawnie.

Model wybierzesz przez `ollama list` / `ollama pull <model>` i wpiszesz jego
nazwę w pole „Model".

Wymagania: nowoczesna przeglądarka (Chrome/Edge 80+, Firefox 113+, Safari 16.4+)
- aplikacja używa `DecompressionStream` (pliki `.gz`/`.zip`), `ReadableStream`
i `BigInt64` w `DataView`. Bez tych API wczytywanie archiwów AI nie zadziała;
zwykłe logi tekstowe działają szerzej.

## Jak używać

1. Wklej surowe logi do pola tekstowego (albo przeciągnij plik, albo użyj
   "Wczytaj plik" - `.log`, `.txt`, `.json`, `.jsonl`, `.gz`, `.zip`).
   Archiwa binarne (np. `.tar.gz`) są odrzucane z czytelnym komunikatem -
   rozpakuj je najpierw.
2. Kliknij **Wyjaśnij**.
3. Każde zdarzenie dostaje kartę: nagłówek po ludzku, krótkie wyjaśnienie,
   waga (kolor), najważniejsze fakty i rozwijane szczegóły techniczne.
   Czasy pokazywane są w Twojej strefie czasowej (czas lokalny).
4. Filtry nad wynikami: wyszukiwarka (słowa, frazy, wykluczanie, pola,
   wyrażenia regularne - opis niżej), "tylko ważne", chipy oraz zakres czasu
   ("od"/"do" - pokazuje tylko zdarzenia z wybranego przedziału; zakres ustawisz
   też klikając słupek na wykresie "Zdarzenia w czasie"). Pole
   "grupuj powtórzenia" scala identyczne zdarzenia w jedną kartę z licznikiem
   ×N - wyłącz je, jeśli chcesz widzieć każdą linię osobno.
5. Motyw wybierasz w nagłówku: jasny, ciemny, systemowy (za ustawieniem
   systemu) albo wysoki kontrast - wybór jest zapamiętywany.
6. Panel **Maskowanie danych wrażliwych** (pod polem logów) pozwala ukryć
   hasła, tokeny, e-maile (domyślnie) oraz adresy IP, numery kart płatniczych
   (tylko liczby przechodzące sumę kontrolną Luhn), PESEL i IBAN (tylko liczby
   z poprawną sumą kontrolną) i własne wzorce. Wyniki,
   eksport i zapytania do AI pokazują wtedy placeholdery, np. `[HASŁO-1]`.
   Przycisk "Włącz wszystkie kategorie" przygotowuje bezpieczny eksport do
   udostępnienia, a eksport przy wyłączonym maskowaniu wymaga potwierdzenia.

## Wyszukiwanie i filtrowanie

W polu wyszukiwania możesz łączyć kilka sposobów szukania - wszystkie podane
warunki muszą być spełnione:

- `error root` - wiele słów: każde musi gdzieś pasować (bez względu na wielkość liter).
- `"failed password"` - dokładna fraza w cudzysłowie.
- `-root`, `-host:web-01`, `-"debug"` - wykluczenie (minus przed dowolnym warunkiem).
- `host:web-01`, `user:root`, `ip:10.0.0.5`, `process:sshd`, `source:wazuh`,
  `severity:critical`, `rule:5716`, `message:timeout`, `raw:port`,
  `time:2026-12-06`, `level:10` - szukanie tylko w wybranym polu. `severity:`
  rozumie też polskie nazwy (`krytyczne`, `ostrzeżenie` itd.).
- `/wzorzec/`, `re:wzorzec` albo `host:/^web-\d+$/` - wyrażenie regularne
  (domyślnie bez względu na wielkość liter; po ukośniku można podać flagi `i`, `m`, `s`).

Ukośnik bez zamykającego ukośnika (np. `/var/log/syslog`) jest szukany dosłownie,
więc ścieżki działają bez cudzysłowów. Błędny wzorzec lub niedomknięty cudzysłów
pokazuje czytelny komunikat pod wyszukiwarką, a taki warunek jest wtedy pomijany.

Czasy w kartach, podpowiedziach słupków i na osi "Zdarzenia w czasie" są
pokazywane w **czasie lokalnym** komputera (np. wpis Wazucha z `+0000` jest
przeliczany na Twoją strefę czasową). Surowa treść logu w szczegółach zostaje
bez zmian (chyba że włączone jest maskowanie danych wrażliwych - wtedy wrażliwe
fragmenty są zastępowane placeholderami).

## Obsługiwane formaty logów

Wszystko jest przetwarzane lokalnie. Dla każdego formatu rozpoznawane są typowe
pola (czas, host, użytkownik, adres IP, poziom) i waga zdarzenia.

**Platformy bezpieczeństwa i chmury**
- **Wazuh** - alert JSON (`rule`, `agent`, `data`...), wagi 0-15.
- **Graylog GELF** - JSON z `host`, `short_message`/`full_message`, `level`.
- **Graylog server log** - `2026-12-06 17:44:43,684 INFO : logger - ...`.
- **Suricata EVE JSON** - alerty/flow: `event_type`, `src_ip`, `dest_ip`,
  sygnatura, waga 1-3.
- **Kubernetes audit** - `audit.k8s.io`: użytkownik, źródłowy IP, zasób, kod.
- **AWS CloudTrail** - `eventSource`/`eventName`, tożsamość, region, kod błędu.
- **Zeek** - logi TSV (`conn.log` itd.) z nagłówkiem `#fields`: czas, adres
  źródłowy i docelowy, protokół, usługa, stan połączenia; linie nagłówkowe
  `#...` są pomijane.

**Zapory, routery i przełączniki**
- **Stormshield, Fortinet, iptables/UFW** - zapory w formacie `klucz=wartość`
  (`src`/`dst`/`proto`/`dport`/`action`, aliasy `srcip`, `SRC`, `DPT`...).
- **Netgear, TP-Link i podobne** - `[Admin login]`, `[Login failed]`,
  `[DHCP IP: ...]`, `[LAN/WAN access from remote]`.
- **Cisco ASA i przełączniki** - `%ASA-N-NNNNNN`, `%LINK-3-UPDOWN`,
  `%LINEPROTO`.
- **HAProxy** - linie load balancera (kod odpowiedzi, backend, czasy).
- **HP i Dell** - logi kontrolerów zarządzania (`iLO`, `iDRAC`), przełączniki
  HP/Aruba/Dell oraz typowe awarie sprzętowe (zasilacz/PSU, wentylator,
  temperatura, RAID, pamięć DIMM) mają wyjaśnienia z poradą, co sprawdzić.
- **Apache / nginx access log** - common i combined; kod odpowiedzi ustawia wagę.

**Systemy, serwery i aplikacje**
- **syslog / RFC3164** - `Dec  6 21:52:49 host proces[pid]: treść` (rok
  wywnioskowany z bieżącej daty, z obsługą przełomu grudzień/styczeń).
- **Windows Event Log XML** - `<Event><System><EventData>`; wielolinijkowy
  wpis to jedno zdarzenie.
- **Kubernetes / containerd (CRI)** - `2026-12-06T10:00:00.123Z stdout F ...`.
- **nginx error log** i **Apache error log** - poziom, pid, adres klienta.
- **PostgreSQL**, **MySQL/MariaDB** i **Zabbix** - logi błędów baz i platformy
  monitoringu Zabbix (serwer/proxy/agent: `pid:data:czas`), z wagą z treści.
- **Dowolny JSON** - typowe pola (`level`, `msg`, `time`, `host`, `user`, `ip`,
  `process`), w tym Docker (`log`, `stream`), journald (`MESSAGE`, `PRIORITY`,
  `__REALTIME_TIMESTAMP`) i winlogbeat (`host.name`); nieznane obiekty
  zachowują surową linię.
- **Dowolny tekst** - nieznane linie dostają fakty i surową treść; nic nie ginie.

Jedna linia logu = jedno zdarzenie. Jeśli log sam niesie licznik powtórzeń
(np. `firedtimes` w Wazuh), wyjaśnienie go wspomina.

## Dostępność (WCAG 2.2 AA)

- Kontrast: tekst ≥ 4.5:1, obramowania kontrolek ≥ 3:1 we wszystkich motywach
  (jasny, ciemny, systemowy i wysoki kontrast - zmierzone, nie zgadywane).
- Pełna obsługa klawiaturą: wczytywanie plików, słupki wykresu (Enter/Spacja),
  pole logów przez link „Przejdź do pola logów".
- Każde pole ma dostępną nazwę (`<label>`, `aria-label`), komunikaty mają
  `role="status"`/`aria-live`, nagłówki są uporządkowane, a ikony przycisków
  mają `aria-label`. Pilnują tego testy `tests/a11y.test.js`.

## Duże pliki i wydajność

- Pliki wczytywane przyciskiem "Wczytaj plik" i przez przeciągnięcie mogą mieć
  maksymalnie **50 MB** (dotyczy też archiwów `.gz`/`.zip` po rozpakowaniu).
  Większy plik nie zawiesza karty - pokazuje się czytelny komunikat z limitem
  i sugestią podzielenia logu albo pobrania mniejszej liczby linii z API.
- Logi większe niż ok. **1 MB** (1 mln znaków) nie są wyświetlane w polu
  tekstowym - w polu pojawia się krótka informacja z rozmiarem i liczbą linii,
  a treść jest trzymana w pamięci. Dzięki temu przeglądarka nie traci sekund
  na przemalowywanie pola przy każdym filtrze. Pole jest wtedy tylko do odczytu,
  żeby nie zgubić wczytanej treści jednym naciśnięciem klawisza - kliknij
  "Wyczyść", żeby wrócić do zwykłego trybu i wczytać inny log.
- Parsowanie 100 tys. linii trwa zwykle 0,05-0,4 s (zależy od formatu i
  długości linii), a grupowanie i pierwsze karty pojawiają się od razu.
- Lista wyników jest wirtualizowana: renderuje się tylko okno kart wokół
  widoku (setki tysięcy grup nie obciążają przeglądarki), a lista
  nierozpoznanych linii pokazuje się po 50 pozycji.
- Wyszukiwarka filtruje 150 ms po ostatnim wpisanym znaku (Enter działa od
  razu). Wyrażenia regularne patrzą na pierwsze 100 000 znaków linii -
  chroni to kartę przed zawieszeniem na jednej ogromnej linii. Analiza całego pliku (podsumowanie, incydenty, wykresy, chipy)
  liczy się raz i jest pamiętana do zmiany wczytanych logów lub reguł -
  kolejne filtry i sortowania przeliczają tylko widok. Nagłówki wyjaśnień
  i tekst do wyszukiwania też są pamiętane per zdarzenie.
- Przy setkach tysięcy linii najlepiej podzielić log na części albo użyć
  importu z API z limitem linii (maks. 10000).

## Maskowanie danych wrażliwych

- Panel **Maskowanie danych wrażliwych** jest domyślnie włączony dla **haseł,
  tokenów i e-maili**. Maskowanie **adresów IP** jest opcjonalne (domyślnie
  wyłączone), podobnie jak własne wzorce.
- Zamiast wrażliwej wartości pokazywany jest **numerowany placeholder**:
  `[HASŁO-1]`, `[TOKEN-1]`, `[E-MAIL-1]`, `[IP-1]` (po angielsku
  `[PASSWORD-1]`, `[EMAIL-1]` itd.) albo `[WŁASNE-1]` dla własnego wzorca bez
  etykiety (z etykietą `KARTA` byłoby to `[KARTA-1]`). Ten sam sekret w obrębie
  jednego logu dostaje ten sam numer, więc widać powtórzenia; numeracja jest
  stała w obrębie logu.
- Maskowanie działa wszędzie tam, gdzie widać treść logu: w kartach zdarzeń,
  incydentach, nierozpoznanych liniach, statystykach i chipach hostów,
  eksporcie Markdown, CSV, JSON, HTML, surowych linii, wydruku/PDF oraz w odpowiedziach AI. **Wyszukiwarka,
  filtry, sortowanie i analiza nadal pracują na oryginalnym logu** - możesz
  szukać po ukrytym IP lub e-mailu.
- Wzorce z zagnieżdżonymi powtórzeniami (np. `(a+)+`), które mogą zawiesić
  przeglądarkę, są odrzucane z wyjaśnieniem; bezpieczne wzorce jak
  `(https?://)+` działają normalnie.
- **Własne wzorce** to wyrażenia regularne (regex) z krótką etykietą, np.
  wzorzec `\b\d{16}\b` z etykietą `KARTA` zamieni numer karty na `[KARTA-1]`.
  Błędny regex jest odrzucany z komunikatem, a na liście może być maksymalnie
  20 wzorców.
- Ustawienia maskowania zapisują się w tej przeglądarce (`localStorage`,
  klucz `maskingSettings`); treść logów i odpowiedzi AI nigdy nie są
  zapisywane.
- **Ważne:** maskowanie jest filtrem **best-effort** - rozpoznaje typowe
  wzorce (np. `password=...`, nagłówki `Authorization`, e-maile), ale nie
  gwarantuje, że usunie każdy sekret z dowolnego tekstu. Przed udostępnieniem
  raportu sprawdź, czy nic wrażliwego nie zostało.
- Uwaga na własne reguły wyjaśnień: reguła zapisuje **oryginalny fragment
  linii** (lokalnie, w `localStorage`) i trafia w tej postaci do pliku eksportu
  reguł. Nie twórz reguł z linii zawierających sekrety - panel reguł pokazuje
  o tym przypomnienie, gdy maskowanie jest włączone.

## Audyt socjotechniczny logów

Po przeanalizowaniu logu aplikacja skanuje go pod kątem treści, której nie
widać w podglądzie, oraz prób manipulacji, i ostrzega z numerem linii
i fragmentem:

- **ukryta treść**: kody ANSI czyniące tekst niewidocznym (biała czcionka
  `37`/`97`, białe tło `47`/`107`, ukrywanie `SGR 8`), niewidzialne znaki
  Unicode (zero-width, sterujące kierunkiem tekstu, BOM, znacznikowe),
  stylowanie HTML ukrywające tekst (`color:white`, `display:none`, ...),
- **próby przejęcia instrukcji** (prompt injection): „ignore previous
  instructions", „you are now", ...
- **podejrzane adresy URL**: skracacze, domeny z homoglifami (`xn--`), dane
  logowania w URL, adresy IP zamiast nazw, linki do plików wykonywalnych,
- **homoglify**: słowa mieszające alfabet łaciński z cyrylicą/greckim,
- **zakodowane payloady**: `eval(...)`, `atob(...)`, `powershell -enc`,
  `curl … | sh`.

To typowy trik socjotechniczny - ktoś wstawia do logu tekst, którego nie
widać, ale który trafi do dalszej analizy albo raportu. Ostrzeżenie pokazuje,
gdzie dokładnie (linia + excerpt z widocznymi kodami).

## AI (opcjonalnie)

- Domyślnie **wyłączone**. Włączasz je w sekcji "Ustawienia AI (opcjonalne)".
- Działa z lokalną Ollamą, dowolnym serwerem zgodnym z OpenAI oraz z
  Google Gemini (wybór dostawcy w ustawieniach; dla Gemini podaj klucz API).
- Do modelu trafia **tylko pojedyncza linia logu**, którą klikniesz - nigdy
  cały wklejony plik. Przy włączonym maskowaniu do modelu trafiają placeholdery
  zamiast haseł, tokenów, e-maili (i IP, jeśli włączone); odpowiedź AI też jest
  wyświetlana po zamaskowaniu. Gdy maskowanie jest wyłączone, nie wysyłaj
  logów z danymi wrażliwymi, jeśli nie ufasz endpointowi.
- Odpowiedź modelu pojawia się na żywo (streaming), więc dłuższe wyjaśnienie
  widać od razu, a nie dopiero po zakończeniu. Wyświetlany tekst jest maskowany
  na bieżąco, tak jak cała reszta odpowiedzi.
- Przełącznik **„tryb offline"** w nagłówku blokuje wszystkie połączenia
  sieciowe aplikacji (AI i import z API) i przerywa trwające żądania.
- Zapytanie ma limit 60 s i można je w trakcie przerwać przyciskiem "Anuluj".
  Przejściowy błąd sieci jest ponawiany (do 3 prób z krótkim odstępem), więc
  chwilowa niedostępność modelu nie kończy się od razu błędem.
  Odpowiedzi AI są pamiętane do zmiany wczytanych logów (przetrwają zmianę
  filtra, sortowania i języka). Zmiana ustawień maskowania czyści zapamiętane
  odpowiedzi AI i podsumowanie.
- Wybrany język wyjaśnień (PL/EN) decyduje też o języku odpowiedzi modelu.
  Po wybraniu English cały interfejs (przyciski, etykiety, komunikaty, raporty)
  przełącza się na angielski. Wybór nie jest zapamiętywany - po odświeżeniu
  wraca polski (w przeglądarce zapisuje się tylko motyw, reguły i maskowanie).
- Klucz API trzymany jest wyłącznie w pamięci karty przeglądarki - nic nie
  jest zapisywane na dysku i po odświeżeniu strony wszystko znika.
- W przeglądarce zapisywany jest tylko wybrany motyw (jasny/ciemny), Twoje
  własne reguły wyjaśnień oraz ustawienia maskowania - ani logi, ani klucz API
  nie są nigdzie zapisywane.
- Jeśli wyłączysz maskowanie i nie ufasz endpointowi, nie wysyłaj do niego
  logów z danymi wrażliwymi (adresy IP, nazwy użytkowników, hasła w treści).

## Import z Graylog / Wazuh API

- W sekcji "Import z Graylog / Wazuh API" podaj adres serwera, użytkownika,
  hasło, zakres czasu (od 15 minut do 30 dni albo zakres własny "od/do")
  i limit (maks. 10000 linii).
- **Graylog**: zapytanie do `/api/search/universal/relative` (zakresy względne)
  albo `/api/search/universal/absolute` (zakres własny).
- **Wazuh indexer**: zapytanie `POST` do `wazuh-alerts-*/_search` z filtrem
  `@timestamp` w wybranym zakresie.
- Wyniki są pobierane partiami po 500, aż zbierze się wybrany limit lub
  skończą się logi. Każda strona ma limit 30 s, a w trakcie pobierania widać
  postęp (`Pobieram... 500/1000`); pobieranie można przerwać przyciskiem
  „Anuluj”.
- Adres `http://` spoza localhosta jest domyślnie **zablokowany** - hasło i logi
  szłyby jawnym tekstem. Świadomie zaznacz „pozwól na http”, jeśli to Twoja
  zaufana sieć; do zdalnych serwerów używaj `https://`.
- Zapytanie idzie wprost z przeglądarki; jeśli serwer nie zezwala na
  połączenia z przeglądarki (CORS), dostaniesz czytelny błąd.

## Własne reguły wyjaśnień

- Gdy linia logu nie da się sparsować (np. uszkodzony JSON), trafia do
  sekcji "Nierozpoznane linie". Wpisz tam, co ta linia znaczy po ludzku,
  i kliknij "Zapisz regułę" - od tej chwili pasujące linie dostają Twoje
  wyjaśnienie.
- Panel **Własne reguły wyjaśnień** (na dole strony) pokazuje zapisane reguły
  i pozwala je edytować ("Edytuj"), usuwać ("×"), a także **eksportować** do
  pliku `reguly-wyjasnien.json` oraz **importować** z powrotem.
- Import scala reguły z istniejącymi: ta sama treść dopasowania (bez względu
  na wielkość liter) aktualizuje wyjaśnienie, nowe reguły są dodawane.
- Reguły zapisują się w pamięci przeglądarki (`localStorage`). Zrób eksport,
  jeśli czyścisz dane przeglądarki albo chcesz przenieść reguły na inny komputer.
- Format pliku to JSON:
  `{ "format": "log-translator-rules", "version": 1, "rules": [{ "match": "tekst w logu", "headline": "wyjaśnienie" }] }`
  (import akceptuje też samą tablicę reguł).

## Pakiet offline

Cały projekt to zwykłe pliki - skopiuj folder (albo zrób z niego ZIP i rozpakuj
gdzie indziej) i otwórz `index.html`. Nic nie wymaga internetu ani instalacji;
AI jest opcjonalne i potrzebuje tylko wskazanego endpointu (np. lokalnego
modelu). W folderze są też próbki logów, dokumentacja, testy i narzędzia
(`node tools/verify-integrity.js`).

## Testy

```
node tests/run.js
```

Testy używają wyłącznie Node.js (bez zależności runtime) i prawdziwych próbek z
katalogu `samples/`. Wymagany Node.js **20.12+** (`DecompressionStream`
z `deflate-raw`); wersja z CI jest w `.node-version` (26, bieżące LTS). Toolchain Rust jest
przypięty w `rust-toolchain.toml`, akcje GitHub Actions są przypięte do pełnych
SHA, a aktualizacje akcji, crate'ów i dev-zależności (`package.json` /
`package-lock.json`) pilnuje Dependabot (`.github/dependabot.yml`).

Wydajność hot-pathów (parser, maskowanie, filtry, raport) zmierzysz bez
zależności: `node tools/bench.js` (domyślnie 10 MB) albo
`node tools/bench.js --mb=50` (limit pliku). Przykładowo przy 50 MB:
parsowanie ~0,5 s, wyjaśnienia ~0,2 s, filtrowanie ~15 ms.

Testy w innych przeglądarkach (Firefox, WebKit/Safari) uruchomisz przez
Playwright - narzędzie deweloperskie, nie zależność projektu:

```
npm install --no-save playwright
npx playwright install firefox webkit
node tools/cross-browser.js
```

Property-based fuzzing (fast-check) to również opcjonalne narzędzie deweloperskie
(dev-zależności w `package.json` są przypięte w `package-lock.json`, CI instaluje
je przez `npm ci`). Bez nich `node tests/run.js` nadal działa bez żadnych zależności:

```
npm ci
node tests/run.js
```

`npm ci` wymaga Node.js 22.12+ (przez fast-check) i instaluje też TypeScript do
sprawdzania typów; bez instalacji testy property-based są pomijane.

Skrypt otwiera `index.html` z dysku, przetwarza mieszany log, przełącza język,
sprawdza maskowanie i regex oraz zgłasza każdy błąd strony. Ostatni wynik:
Firefox i WebKit bez błędów.

## Licencja i integralność kodu

Projekt jest udostępniany na licencji **MIT** (plik `LICENSE`) - możesz go
używać, zmieniać i udostępniać dalej, zachowując notę copyright.

Aplikacja działa lokalnie z `file://`, więc nikt nie może technicznie
zablokować modyfikacji plików, które masz na dysku. Dostępne są za to:

- `node tools/verify-integrity.js` - porównuje pliki aplikacji z
  `integrity.json` (skróty SHA-256). Uruchom to na otrzymanej kopii, zanim ją
  otworzysz. `--write` odtwarza manifest po własnych zmianach; jeśli nie ufasz
  też manifestowi, porównaj go z zaufaną kopią (np. z GitHuba).
- Podpis manifestu (ed25519, bez zależności): `node tools/sign-integrity.js --keygen`
  tworzy raz parę kluczy (prywatny poza repo, w `~/.config/tr-g-w/`),
  `node tools/sign-integrity.js` podpisuje manifest (`integrity.sig`), a
  `node tools/sign-integrity.js --verify` sprawdza go kluczem publicznym
  (`integrity.pub`). Podpis wykryje podmianę kodu **i** manifestu razem - pod
  warunkiem, że porównasz klucz publiczny z zaufaną kopią.
- `tests/code-guard.test.js` - blokuje w kodzie `eval`, `new Function`,
  `document.write`, wstawianie treści przez `innerHTML`, inline handlery
  zdarzeń, `javascript:` i zdalne skrypty, czyli typowe drogi dodania
  złośliwego kodu do strony - oraz **kanały telemetrii/wycieku**:
  `sendBeacon`, `WebSocket`, `EventSource`, service worker, IndexedDB, zapis
  `document.cookie` i geolokalizację. Aplikacja nie ma telemetrii i nie może
  jej dostać bez zaczerwienienia testów.
- CSP w `index.html` - blokuje wykonanie wstrzykniętego kodu, a treść logów
  jest zawsze renderowana jako tekst (bez interpretacji HTML).

## Certyfikaty i podpisy wydania

- **Podpisany manifest integralności** jest w repo: `integrity.pub` (klucz
  publiczny ed25519) i `integrity.sig` (podpis `integrity.json`). Weryfikacja:
  `node tools/sign-integrity.js --verify` - po porównaniu `integrity.pub`
  z zaufaną kopią. Klucz prywatny leży poza repo
  (`~/.config/tr-g-w/integrity-key.pem`) - zrób jego kopię.
- **Paczka wydania**: lokalnie w `release/` leży ZIP projektu i `SHA256SUMS`
  (`Get-FileHash -Algorithm SHA256 <plik>`). Dołącz oba do GitHub Release.
- **Podpisywanie commitów i tagów** (GitHub pokaże „Verified") - wymaga
  Twojego klucza GPG lub SSH:
  ```
  git config user.signingkey <klucz>
  git config commit.gpgsign true
  git tag -s v1.2.0 -m "opis wydania"
  ```
  Klucz publiczny dodaj w GitHub → Settings → SSH and GPG keys.
- **HTTPS** dotyczy tylko sytuacji, gdy hostujesz aplikację: GitHub Pages
  daje certyfikat automatycznie, a lokalnie (np. dla Ollamy po https) użyj
  `mkcert`.
- **Attestacje**: OpenSSF Scorecard działa jako workflow (`.github/workflows/scorecard.yml`)
  i publikuje wyniki do API OpenSSF (badge w README). SLSA provenance
  dotyczy artefaktów buildu - ten projekt nie ma buildu aplikacji (tylko
  opcjonalny WASM), więc Scorecard jest tu właściwą attestacją.

## Audyt Lighthouse (opcjonalny, tylko przy rozwoju)

Lighthouse nie obsługuje adresów `file://`, więc uruchom chwilowy serwer
statyczny w katalogu projektu i wskaż go Lighthouse'owi (wymaga Chrome):

```
npx lighthouse http://localhost:8000/index.html \
  --only-categories=accessibility,best-practices,performance \
  --chrome-flags="--headless=new"
```

Ścieżkę do Chrome podaj przez `--chrome-path`, jeśli Lighthouse jej nie znajdzie:
Windows `"C:\Program Files\Google\Chrome\Application\chrome.exe"`,
macOS `"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"`,
Linux zwykle `google-chrome` w `PATH`.

Ostatni wynik: performance 100, accessibility 100, best-practices 100.
Lighthouse nie jest zależnością projektu - uruchamia się przez `npx`.

## Sprawdzanie typów (opcjonalne, tylko przy rozwoju)

Kod pozostaje czystym JS bez buildu, ale wszystkie moduły aplikacji
(`parser.js`, `mask.js`, `explain.js`, `i18n.js`, `ai.js`, `app.js`) mają
adnotacje JSDoc i można je sprawdzić TypeScriptem bez żadnych zmian
w działaniu aplikacji:

```
npm ci
npm run typecheck
```

Konfiguracja: `jsconfig.json` (`checkJs`, `noEmit`, bez ścisłego `any`).
Deklaracje globali Node/przeglądarki dla klasycznych skryptów są w `types/`
(`getElementById` celowo zwraca `any` - patrz `types/dom-stubs.d.ts`).

## Struktura plików

```
index.html      # cały interfejs
styles.css      # wygląd
rules.js        # słownik wyjaśnień (reguły Wazuh, Windows, frazy; PL/EN)
mask.js         # maskowanie danych wrażliwych (sekrety, tokeny, e-maile, IP, karty, wzorce)
parser.js       # rozpoznawanie formatów (Wazuh, GELF, syslog, access log, JSON) -> wspólny model zdarzenia
explain.js      # silnik wyjaśnień (PL/EN)
ai.js           # opcjonalny klient AI (OpenAI-compatible, Gemini)
app.js          # logika UI
samples/        # prawdziwe logi z Wazuh i Graylog do wypróbowania
tests/          # testy w Node (jednostkowe i integracyjny)
docs/           # projekt i plan w docs/superpowers/
package.json    # dev-zależności (fast-check, TypeScript) i skrypty
package-lock.json # przypięte wersje i skróty dev-zależności
```
