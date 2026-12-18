# Translator logów Graylog / Wazuh

Lokalna aplikacja webowa, która zamienia surowe logi z Grayloga i Wazucha na
czytelne po polsku wyjaśnienia - co się stało, jak poważne i gdzie. Dla osób,
które nie chcą (lub nie muszą) rozumieć technicznego żargonu.

## Jak uruchomić

Nie trzeba nic instalować: otwórz `index.html` w przeglądarce (podwójne
kliknięcie). Aplikacja działa w całości na Twoim komputerze.

Do opcjonalnych funkcji AI potrzebny jest model - np. lokalnie
[Ollama](https://ollama.com) (`ollama serve`, domyślny endpoint
`http://localhost:11434/v1`) albo dowolny inny serwer zgodny z API OpenAI.

> **Uwaga przy AI:** gdy strona jest otwarta bezpośrednio z dysku (`file://`),
> przeglądarka może blokować połączenie z lokalnym modelem (CORS). Wtedy
> uruchom dowolny prosty serwer statyczny w katalogu projektu (np.
> `python -m http.server` w WSL albo `npx serve`) i otwórz aplikację pod
> `http://localhost:...`. Podstawowe funkcje działają zawsze, bez serwera.

## Jak używać

1. Wklej surowe logi do pola tekstowego (albo przeciągnij plik, albo użyj
   "Wczytaj plik" - `.log`, `.txt`, `.json`, `.jsonl`, `.gz`, `.zip`).
2. Kliknij **Wyjaśnij**.
3. Każde zdarzenie dostaje kartę: nagłówek po ludzku, krótkie wyjaśnienie,
   waga (kolor), najważniejsze fakty i rozwijane szczegóły techniczne.
   Czasy pokazywane są w Twojej strefie czasowej (czas lokalny).
4. Filtry nad wynikami: wyszukiwarka (słowa, frazy, wykluczanie, pola,
   wyrażenia regularne - opis niżej), "tylko ważne" i chipy.
5. Motyw jasny/ciemny przełączasz przyciskiem w nagłówku - wybór jest
   zapamiętywany.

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
bez zmian.

## Obsługiwane formaty logów

- **Wazuh** - alert JSON (`rule`, `agent`, `data`...), wagi 0-15.
- **Graylog GELF** - JSON z `host`, `short_message`/`full_message`, `level`.
- **Graylog server log** - plaintext `2026-12-06 17:44:43,684 INFO : logger - ...`.
- **syslog / RFC3164** - `Dec  6 21:52:49 host proces[pid]: treść`.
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
  na przemalowywanie pola przy każdym filtrze. Wpisanie własnego tekstu w pole
  albo "Wyczyść" wraca do zwykłego trybu.
- Parsowanie 100 tys. linii trwa zwykle 0,05-0,4 s (zależy od formatu i
  długości linii), a grupowanie i pierwsze karty pojawiają się od razu.
- Wyniki pokazują się partiami: najpierw 100 grup (przycisk "Pokaż więcej"),
  a lista nierozpoznanych linii po 50 pozycji.
- Wyszukiwarka filtruje 150 ms po ostatnim wpisanym znaku (Enter działa od
  razu). Analiza całego pliku (podsumowanie, incydenty, wykresy, chipy)
  liczy się raz i jest pamiętana do zmiany wczytanych logów lub reguł -
  kolejne filtry i sortowania przeliczają tylko widok. Nagłówki wyjaśnień
  i tekst do wyszukiwania też są pamiętane per zdarzenie.
- Przy setkach tysięcy linii najlepiej podzielić log na części albo użyć
  importu z API z limitem linii (maks. 10000).

## AI (opcjonalnie)

- Domyślnie **wyłączone**. Włączasz je w sekcji "Ustawienia AI (opcjonalne)".
- Działa z lokalną Ollamą, dowolnym serwerem zgodnym z OpenAI oraz z
  Google Gemini (wybór dostawcy w ustawieniach; dla Gemini podaj klucz API).
- Do modelu trafia **tylko pojedyncza linia logu**, którą klikniesz - nigdy
  cały wklejony plik.
- Zapytanie ma limit 60 s i można je w trakcie przerwać przyciskiem "Anuluj".
  Odpowiedzi AI są pamiętane do zmiany wczytanych logów (przetrwają zmianę
  filtra, sortowania i języka).
- Wybrany język wyjaśnień (PL/EN) decyduje też o języku odpowiedzi modelu.
- Klucz API trzymany jest wyłącznie w pamięci karty przeglądarki - nic nie
  jest zapisywane na dysku i po odświeżeniu strony wszystko znika.
- W przeglądarce zapisywany jest tylko wybrany motyw (jasny/ciemny) oraz Twoje
  własne reguły wyjaśnień - ani logi, ani klucz API nie są nigdzie zapisywane.
- Jeśli nie ufasz endpointowi, nie wysyłaj do niego logów z danymi
  wrażliwymi (adresy IP, nazwy użytkowników, hasła w treści).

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
  postęp (`Pobieram... 500/1000`).
- Adres `http://` spoza localhosta pokazuje ostrzeżenie - hasło i logi idą
  wtedy jawnym tekstem. Do zdalnych serwerów używaj `https://`.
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

## Struktura plików

```
index.html      # cały interfejs
styles.css      # wygląd
rules.js        # słownik wyjaśnień (reguły Wazuh, Windows, frazy)
parser.js       # rozpoznawanie formatów -> wspólny model zdarzenia
explain.js      # silnik wyjaśnień po polsku
ai.js           # opcjonalny klient AI (OpenAI-compatible)
app.js          # logika UI
samples/        # prawdziwe logi z Wazuh i Graylog do wypróbowania
tests/          # testy w Node
docs/           # projekt i plan w docs/superpowers/
```
