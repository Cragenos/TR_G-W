# Maskowanie danych wrażliwych - projekt

Data: 2026-12-18
Status: zatwierdzony
Powiązany dokument: `docs/superpowers/specs/2026-12-06-log-translator-design.md`

## Cel

Dodać do translatora logów ochronę prywatności: hasła, tokeny, klucze API,
e-maile i - na życzenie - adresy IP mają być ukrywane wszędzie tam, gdzie log
opuszcza pamięć aplikacji albo trafia do innego człowieka lub modelu AI.

Maskowanie ma być zrozumiałe dla osoby nietechnicznej: zamiast sekretu widać
czytelny placeholder, np. `[HASŁO-1]`, `[E-MAIL-2]`, `[IP-1]`.

## Decyzje (zatwierdzone)

1. **Podejście A - maskowanie na wyjściu.** Parser, grupowanie, statystyki,
   wykrywanie incydentów i wyszukiwarka pracują na oryginalnych danych.
   Maskowanie jest stosowane dopiero przy budowaniu tekstu dla użytkownika,
   eksportu i zapytań AI.
2. **Domyślnie włączone:** hasła i sekretne pola, tokeny/klucze oraz e-maile.
   Adresy IP są domyślnie **wyłączone** (jeden przełącznik je włącza).
3. **Placeholdery numerowane i stałe w obrębie wczytanego logu.** Ta sama
   wartość dostaje ten sam numer w kartach, incydentach, eksporcie i AI, więc
   widać, że np. dwa wpisy dotyczą tego samego adresu IP.
4. Przełącznik główny + kategorie + własne wzorce regex z etykietą.
5. Ustawienia maskowania zapisują się w `localStorage`; treść logów nigdy.

## Zakres

### Maskowane kategorie

- **Hasła i sekretne pola** - wartości po kluczach typu `password`, `passwd`,
  `pwd`, `secret`, `client_secret`, `private_key`, `credentials`, `cookie`,
  `set-cookie`, `session`, `sessionid`, `csrf`, `xsrf`. Obsługiwane są warianty
  `klucz=wartość`, `klucz: wartość`, JSON w cudzysłowach oraz wartości w
  apostrofach.
- **Tokeny i klucze** - wartości po kluczach typu `token`, `access_token`,
  `refresh_token`, `auth_token`, `api_key`, `apikey`, `authorization`; prefiksy
  `Bearer` i `Basic`; JWT (`eyJ...`); rozpoznawalne klucze typu `sk-...`,
  `ghp_...`, `github_pat_...`, `xox...`, `AKIA...`, `AIza...`, `glpat-...`,
  `npm_...`.
- **E-maile** - typowy adres `nazwa@domena.tld`.
- **Adresy IP (opcjonalnie)** - IPv4 oraz typowe IPv6 (pełne i skrócone z
  `::`). Kategoria domyślnie wyłączona, bo adresy IP często są potrzebne do
  zrozumienia zdarzenia.
- **Własne wzorce** - regex + etykieta, np. `\b\d{16}\b` + `KARTA`. Wzorce
  mają pierwszeństwo przed wbudowanymi kategoriami. Są kompilowane z flagami
  `gi`; niepoprawny regex jest odrzucany przy dodawaniu.

### Gdzie maskowanie działa

- Karty zdarzeń: nagłówek, opis, fakty, zwijane szczegóły (surowe linie i pola
  `extra`).
- Banner incydentów (nagłówki i opisy, w tym adresy IP w opisach brute force).
- Lista nierozpoznanych linii.
- Etykiety hostów na wykresie „Najaktywniejsze hosty” i w chipach (filtrowanie
  nadal używa oryginalnej wartości hosta).
- Eksport Markdown oraz wydruk/PDF. W raporcie Markdown pojawia się krótka
  informacja, że dane wrażliwe są zamaskowane.
- Zapytania do AI: pojedyncze zdarzenie (surowa linia, nagłówek, fakty) oraz
  podsumowanie całości (nagłówek grupy, host, pierwsza linia logu). Odpowiedzi
  AI też przechodzą przez masker przed pokazaniem - dodatkowa ochrona, gdyby
  model powtórzył wrażliwy fragment.
- Klucz pamięci odpowiedzi AI zawiera ustawienia maskowania; zmiana ustawień
  czyści zapamiętane odpowiedzi i podsumowanie AI.

### Gdzie maskowanie nie działa

- Pole tekstowe z wklejonym logiem - to surowe źródło danych, nie wynik.
- Wewnętrzne zdarzenia, grupowanie, statystyki, wykrywanie incydentów i
  wyszukiwarka - dzięki temu `ip:10.0.0.5` i `user@example.com` nadal znajdują
  wpisy, a logika brute force działa.
- Panel własnych reguł i eksport reguł - to konfiguracja użytkownika, nie log.
  Reguła zapisuje oryginalny fragment linii, żeby mogła dopasować przyszłe
  logi. Przy włączonym maskowaniu panel dostanie uwagę, żeby nie tworzyć
  reguł z linii zawierających sekrety.
- Nazwy plików i komunikaty statusowe.

## Architektura

### Nowy moduł `mask.js`

Klasyczny skrypt JS (bez ES modules), z guardem
`if (typeof module !== 'undefined' && module.exports)` i testami w Node.

Publiczne API:

```js
const MASKING_DEFAULTS = {
  enabled: true,
  secrets: true,
  tokens: true,
  emails: true,
  ips: false,
  customPatterns: [],
};

sanitizeMaskingSettings(value); // bezpieczne ustawienia z localStorage
maskingSettingsKey(settings);   // stabilny klucz cache/odświeżania
createMasker(settings, lang);   // { enabled, key, mask(text) }
```

`createMasker` trzyma mapy `oryginał -> numer` dla każdej kategorii. Dzięki
temu numeracja jest stała w obrębie jednego maskera. Nowy masker powstaje po
zmianie ustawień, języka albo wczytaniu innego logu.

Kolejność działania: własne wzorce → tokeny → hasła/sekretne pola → e-maile →
IP. Placeholdery nie są ponownie maskowane przez wbudowane reguły.

### Placeholdery

- PL: `[HASŁO-1]`, `[TOKEN-1]`, `[E-MAIL-1]`, `[IP-1]`, `[WŁASNE-1]`.
- EN: `[PASSWORD-1]`, `[TOKEN-1]`, `[EMAIL-1]`, `[IP-1]`, `[CUSTOM-1]`.
- Własny wzorzec używa etykiety użytkownika, np. `[KARTA-1]`. Etykieta jest
  skracana i normalizowana (bez nawiasów, maks. 24 znaki); pusta daje
  `[WŁASNE-1]` / `[CUSTOM-1]`.

### Ustawienia i trwałość

- Klucz `localStorage`: `maskingSettings`.
- Przechowywany kształt: `{ enabled, secrets, tokens, emails, ips,
  customPatterns: [{ pattern, label }] }`.
- Brak klucza lub uszkodzone dane = domyślne ustawienia.
- Maks. 20 własnych wzorców, wzorzec do 200 znaków, etykieta do 24 znaków.
- Logi, odpowiedzi AI i zamaskowane teksty nie są zapisywane w storage.
- Zmiana ustawień: zapis, reset maskera, wyczyszczenie odpowiedzi AI,
  przerysowanie widoku.

### Integracja z `app.js`

- Globalny `masker` i `maskingSettings`, tworzone w `init()`.
- `currentMasker()` zwraca aktualny masker (identity, gdy wyłączone).
- `renderGroupCard`, `renderIncidents`, `renderStats`, `renderChips`,
  `appendUnparsedBatch`, `fillPrintReport` i `exportMarkdown` korzystają z
  maskera.
- `buildMarkdownReport(groups, explain, options)` dostaje opcjonalne
  `options.maskText` i `options.masked`.
- `refresh()` przerenderowuje incydenty, nierozpoznane linie, statystyki i
  chipy także przy zmianie klucza maskowania, nie tylko przy zmianie analizy.
- `unparsedState` i `chipsKey` zawierają klucz maskowania.
- Nowy log lub „Wyczyść” resetuje masker (numeracja zaczyna się od 1).
- `aiConfigFromForm()` dokłada `maskText: currentMasker().mask`.

### Integracja z `ai.js`

`buildAIMessages`, `explainWithAI`, `buildSummaryMessages` i
`summarizeWithAI` dostają opcjonalny `maskText` (domyślnie identity), aby
zachować zgodność z istniejącymi testami. Maskowanie obejmuje:

- pojedyncze zdarzenie: `event.raw`, `explanation.headline`, wartości faktów;
- podsumowanie: `group.headline`, `group.host` i pierwsza linia `raw`
  (najpierw maskowanie całej linii, potem skrócenie do 300 znaków).

## UI

Nowy zwijany panel `#masking-settings` obok „Ustawienia AI”:

- przełącznik główny „ukrywaj dane wrażliwe w kartach, eksporcie i AI”;
- kategorie: hasła i sekretne pola, tokeny i klucze, e-maile, adresy IP;
- informacja: „Wyszukiwarka nadal działa na oryginalnym logu - możesz szukać
  po ukrytym IP lub e-mailu”;
- lista własnych wzorców z etykietą i przyciskiem usuwania;
- pola „Wzorzec (regex)” i „Etykieta” + „Dodaj wzorzec”;
- komunikaty o błędzie regexu/duplikacie i o zapisie;
- podsumowanie panelu pokazuje stan, np. „Maskowanie danych wrażliwych
  (włączone: hasła, tokeny, e-maile)”.
- przy wyłączonym przełączniku głównym kategorie i dodawanie wzorców są
  nieaktywne, ale zapisane ustawienia zostają.

Aktualizacja tekstu prywatności przy AI: gdy maskowanie jest włączone, linie
wysyłane do modelu są wcześniej ukrywane; gdy wyłączone - obowiązuje obecne
ostrzeżenie.

## Wydajność

- Maskowanie dotyczy tylko renderowanych fragmentów (100 kart na partię,
  50 nierozpoznanych linii), eksportu i wywołań AI - nie całego pliku przy
  każdym filtrze.
- Wyszukiwarka i analiza pozostają na oryginale, więc nie zwalniają.
- Masker nie tworzy kopii całego logu; mapy numerów rosną tylko dla wartości,
  które faktycznie pojawiły się w wyjściu.
- Eksport dużego raportu może potrwać dłużej niż dotąd - to operacja świadoma,
  uruchamiana przyciskiem. Jeśli pomiar pokaże problem, dodamy komunikat
  „Przygotowuję raport...” przed budowaniem pliku.

## Testy

- Nowy `tests/mask.test.js`:
  - domyślne kategorie i wyłączony master switch;
  - hasła w `=`, `:`, JSON i cudzysłowach; `Bearer`, JWT, prefiksy kluczy;
  - e-maile; IPv4 (także odrzucanie niepoprawnych oktetów i dat) oraz IPv6;
  - stała numeracja między wywołaniami i dla powtórzonych wartości;
  - własne wzorce: pierwszeństwo, etykiety, niepoprawny regex, limit;
  - brak podwójnego maskowania placeholderów;
  - etykiety PL/EN;
  - `sanitizeMaskingSettings` i stabilny `maskingSettingsKey`.
- `tests/ai.test.js`: maskowanie raw/nagłówka/faktów i digestu podsumowania;
  brak maskowania bez `maskText` (zgodność).
- `tests/app.test.js`: `buildMarkdownReport` z maskowaniem (nagłówek, host,
  opis, surowa linia, nota) i bez (dotychczasowy wynik).
- Przeglądarka: karty, szczegóły, incydenty, nierozpoznane, chipy, wykresy,
  eksport MD, wydruk, AI (mock `fetch`), własny wzorzec, przełączanie IP,
  trwałość po odświeżeniu, wyszukiwanie po oryginalnym IP/e-mailu, brak
  błędów konsoli.
- Wszystkie dotychczasowe testy (102) muszą przechodzić.

## Poza zakresem

- Odszyfrowywanie / przywracanie oryginału pojedynczym kliknięciem.
- Maskowanie panelu i eksportu własnych reguł (konfiguracja użytkownika).
- Gwarancja, że każdy możliwy sekret zostanie rozpoznany - to filtr
  best-effort; README ostrzeże, żeby sprawdzić raport przed udostępnieniem.
- Szyfrowanie localStorage, konta użytkowników, historia logów.
- Zmiana formatu reguł własnych.

## Kryteria akceptacji

1. Po otwarciu aplikacji hasła, tokeny i e-maile są maskowane w kartach,
   incydentach, nierozpoznanych liniach, eksporcie i AI; IP pozostają widoczne
   do włączenia kategorii.
2. Placeholdery są numerowane i spójne w całym wczytanym logu.
3. Wyszukiwarka nadal znajduje wpisy po oryginalnym IP/e-mailu, a wyniki
   pokazują placeholdery.
4. Własny wzorzec można dodać, usunąć i przetrwa on odświeżenie strony;
   niepoprawny regex dostaje czytelny błąd.
5. Zmiana ustawień czyści odpowiedzi AI i odświeża cały widok.
6. Testy: dotychczasowe + nowe, bez błędów konsoli w przeglądarce.
7. README opisuje maskowanie, domyślne ustawienia, własne wzorce i ograniczenia.
8. Zmiany na gałęzi `feature/sensitive-data-masking`, commit po weryfikacji.
