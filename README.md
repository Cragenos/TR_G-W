# Translator logów Graylog / Wazuh

> English version: [README.en.md](README.en.md)

![CI](https://github.com/Cragenos/TR_G-W/actions/workflows/ci.yml/badge.svg)

Lokalna aplikacja webowa, która zamienia surowe logi z Grayloga i Wazucha na
czytelne po polsku wyjaśnienia - co się stało, jak poważne i gdzie. Dla osób,
które nie chcą (lub nie muszą) rozumieć technicznego żargonu.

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
`http://localhost:11434/v1`) albo dowolny inny serwer zgodny z API OpenAI.

> **Uwaga przy AI:** gdy strona jest otwarta bezpośrednio z dysku (`file://`),
> przeglądarka może blokować połączenie z lokalnym modelem (CORS). Wtedy
> uruchom dowolny prosty serwer statyczny w katalogu projektu (np.
> `python -m http.server` w WSL albo `npx serve`) i otwórz aplikację pod
> `http://localhost:...`. Podstawowe funkcje działają zawsze, bez serwera.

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
5. Motyw jasny/ciemny przełączasz przyciskiem w nagłówku - wybór jest
   zapamiętywany.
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

- **Wazuh** - alert JSON (`rule`, `agent`, `data`...), wagi 0-15.
- **Graylog GELF** - JSON z `host`, `short_message`/`full_message`, `level`.
- **Graylog server log** - plaintext `2026-12-06 17:44:43,684 INFO : logger - ...`.
- **syslog / RFC3164** - `Dec  6 21:52:49 host proces[pid]: treść`.
- **Apache / nginx access log** - format common i combined,
  np. `10.0.0.5 - - [06/Dec/2026:21:52:49 +0100] "GET / HTTP/1.1" 200 512`. Kod
  odpowiedzi ustawia wagę (4xx = uwaga, 5xx = ostrzeżenie), a adres klienta,
  czas i user-agent trafiają do faktów.
- **Stormshield, Fortinet i inne zapory KV** - linie `id=firewall ... src=...
  dst=... proto=... dport=... action=...` (także `srcip`/`dstip`/`dstport`
  Fortineta i `SRC`/`DST`/`DPT` iptables/UFW) są parsowane - adres źródłowy,
  cel, port i akcja trafiają do faktów, a zdarzenie jest wyjaśniane jako ruch
  zapory.
- **Netgear, TP-Link i podobne routery/przełączniki** - komunikaty
  `[Admin login]`, `[Login failed]`, `[DHCP IP: ...]`,
  `[LAN/WAN access from remote]` dostają czytelne wyjaśnienia (logowanie do
  panelu, nieudane logowanie, lease DHCP, zdalny dostęp).
- **Cisco i zapory hosta** - `%LINK-3-UPDOWN`/`%LINEPROTO` (stan portu),
  `%ASA-N-NNNNNN` (Cisco ASA) oraz `[UFW BLOCK]`/iptables (zapora hosta) mają
  własne wyjaśnienia.
- **Kubernetes / containerd (CRI)** - `2026-12-06T10:00:00.123Z stdout F …`
  (czas, strumień stdout/stderr, treść).
- **nginx error log** - `2026/12/06 10:00:00 [error] …` z wagą z poziomu
  (crit/alert → krytyczne, error → ostrzeżenie).
- **PostgreSQL** - `2026-12-06 10:00:00.123 CET [1234] ERROR: …` (pid, poziom,
  strefa czasowa w szczegółach).
- **Windows Event Log XML** - `<Event>` z `System` (EventID, Provider,
  TimeCreated, Computer) i `EventData`; wielolinijkowe zdarzenia są łączone
  w jedno, dopóki nie pojawi się `</Event>`.
- **MySQL / MariaDB** - log błędów `2026-12-06T10:00:00Z 12 [ERROR] …` (wątek,
  poziom, waga).
- **HAProxy** - linie load balancera są wyjaśniane (kod odpowiedzi, backend,
  czasy w treści).
- **Suricata EVE JSON** - alerty/flow z `event_type`, `src_ip`, `dest_ip`,
  sygnaturą i wagą (1 = krytyczna, 2 = ostrzeżenie, 3 = uwaga).
- **k8s audit** - `{"kind":"Event","apiVersion":"audit.k8s.io/v1",…}`: użytkownik,
  źródłowy adres IP, `verb` + zasób + kod odpowiedzi.
- **AWS CloudTrail** - `eventSource`/`eventName`, użytkownik, adres źródłowy,
  region i kod błędu (błąd → ostrzeżenie).
- **Apache error log** - `[Sun Dec 06 … 2026] [core:error] [client …] …`
  z poziomem, pid i adresem klienta.
- **Dowolny JSON** - obiekty JSON z typowymi polami (`level`/`severity`,
  `msg`/`message`, `time`/`timestamp`, `host`, `user`, `ip`, `process`) są
  mapowane na wspólne pola; działa też styl Dockera (`log`, `stream`),
  journald (wielkie litery: `MESSAGE`, `PRIORITY`, `__REALTIME_TIMESTAMP`,
  `_HOSTNAME`) i winlogbeat (`host.name`). Nieznane obiekty zachowują surową
  linię jako treść.
- **Dowolny tekst** - nieznane linie dostają fakty + surową treść; nic nie ginie.

Jedna linia logu = jedno zdarzenie. Jeśli log sam niesie licznik powtórzeń
(np. `firedtimes` w Wazuh), wyjaśnienie go wspomina.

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
- Wyniki pokazują się partiami: najpierw 100 grup (przycisk "Pokaż więcej"),
  a lista nierozpoznanych linii po 50 pozycji.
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

## Testy

```
node tests/run.js
```

Testy używają wyłącznie Node.js (bez zależności) i prawdziwych próbek z
katalogu `samples/`.

## Licencja i integralność kodu

Projekt jest udostępniany na licencji **MIT** (plik `LICENSE`) - możesz go
używać, zmieniać i udostępniać dalej, zachowując notę copyright.

Aplikacja działa lokalnie z `file://`, więc nikt nie może technicznie
zablokować modyfikacji plików, które masz na dysku. Dostępne są za to:

- `node tools/verify-integrity.js` - porównuje pliki aplikacji z
  `integrity.json` (skróty SHA-256). Uruchom to na otrzymanej kopii, zanim ją
  otworzysz. `--write` odtwarza manifest po własnych zmianach; jeśli nie ufasz
  też manifestowi, porównaj go z zaufaną kopią (np. z GitHuba).
- `tests/code-guard.test.js` - blokuje w kodzie `eval`, `new Function`,
  `document.write`, wstawianie treści przez `innerHTML`, inline handlery
  zdarzeń, `javascript:` i zdalne skrypty, czyli typowe drogi dodania
  złośliwego kodu do strony.
- CSP w `index.html` - blokuje wykonanie wstrzykniętego kodu, a treść logów
  jest zawsze renderowana jako tekst (bez interpretacji HTML).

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
npx -y -p typescript tsc -p jsconfig.json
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
```
