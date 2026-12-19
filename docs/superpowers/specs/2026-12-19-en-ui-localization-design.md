# Pełna lokalizacja interfejsu na angielski - projekt

Data: 2026-12-19
Status: do zatwierdzenia (po przeglądzie wykonawcy)

## Cel

Po wybraniu języka **English** cały interfejs ma być po angielsku: przyciski,
etykiety, podpowiedzi, placeholdery, `title`, `aria-label`, komunikaty statusów
i błędów. Dziś EN dotyczy tylko wyjaśnień, raportów i promptów AI.

## Cele / nie-cele

**Cele**
- Wszystkie teksty widoczne dla użytkownika przełączają się z językiem.
- PL pozostaje domyślny i źródłowy (fallback, gdy brak klucza).
- Mechanizm jest testowalny w Node bez DOM.

**Nie-cele**
- Inne języki niż PL/EN.
- Tłumaczenie treści logów - tylko interfejs.
- Zapamiętywanie języka w `localStorage` - nadal dozwolone są wyłącznie
  `theme`, `customRules`, `maskingSettings`; język żyje w pamięci karty.

## Ograniczenia

- Działa z `file://`, bez buildu i zależności.
- `i18n.js` jest klasycznym skryptem ładowanym przed `app.js`, ale też modułem
  dla Node - używa wzorca dual-env jak `app.js`/`mask.js`
  (`typeof module !== 'undefined' && module.exports`) i jest re-eksportowany
  przez `require('./i18n.js')` w `app.js` oraz `ai.js`.
- Klasyczne skrypty dzielą globalny zakres leksykalny: żadna nazwa z `i18n.js`
  (`I18N`, `t`, `plural`, `applyStaticTranslations`) nie może być ponownie
  deklarowana w `app.js`.
- Etykiety wag i słownik wyjaśnień mają już własne PL/EN - ich nie duplikujemy.

## Rozważane podejścia

- **A. `data-i18n` + słownik `i18n.js`** - jedno źródło prawdy, słownik
  testowalny, proste dodawanie kluczy. Wybrane przez użytkownika.
- B. Druga strona `index.en.html` - dwa pliki do synchronizacji i utrata stanu
  przy przełączeniu.
- C. Mapowanie polskich tekstów na angielskie w runtime - kruche przy zmianie
  interpunkcji, problemy z liczbą mnogą i parametrami.

## Projekt

### `i18n.js` (nowy plik, ładowany przed `app.js`)

```js
const I18N = {
  pl: { 'header.title': 'Translator logów Graylog / Wazuh', ... },
  en: { 'header.title': 'Graylog / Wazuh log translator', ... },
};
function t(key, lang = 'pl', params)  // interpolacja {name}; nieznany klucz -> PL -> klucz
function plural(lang, n, forms)       // patrz kontrakt niżej
function applyStaticTranslations(lang, root = document)
```

- Klucze w przestrzeniach: `header.*`, `input.*`, `search.*`, `masking.*`,
  `ai.*`, `api.*`, `results.*`, `unparsed.*`, `rules.*`, `export.*`, `stats.*`,
  `status.*`, `error.*`.
- **Kontrakt `plural`** (doprecyzowany w planie): `forms` jest kluczowany
  językiem, `{ pl: { one, few, many }, en: { one, other } }`, bo wspólne
  `one` nie da się jednocześnie wyrazić po polsku i angielsku. PL wybiera
  `one`/`few`/`many` (reguły jak w `pluralPL`), EN wybiera `one`/`other`
  (fallback `other` → `many`). Istniejące `pluralPL` zostaje bez zmian
  (jest eksportowane i testowane) - nowe miejsca używają `plural`.

### HTML

- `data-i18n` dostają **tylko elementy zawierające wyłącznie tekst**;
  `applyStaticTranslations` podmienia ich `textContent`.
- Etykiety opakowujące kontrolki (checkboxy, selecty, inputy) zachowują
  kontrolkę i dostają owinięty `<span data-i18n>` na sam tekst
  (np. `<label><input …> <span data-i18n="masking.ips">adresy IP</span></label>`).
- Podpowiedź wyszukiwarki z `<code>` jest dzielona na spany `data-i18n`
  (bez `innerHTML`).
- Atrybuty: `data-i18n-placeholder`, `data-i18n-title`, `data-i18n-aria-label`.
- `document.title` i `<html lang>` są ustawiane przy zmianie języka
  (`app.title`).
- **Kolejność**: `applyStaticTranslations(lang)` wykonuje się zawsze
  **przed** `refresh()`; elementy z tekstem dynamicznym (`#summary-counts`,
  `#unparsed-title`, `#rules-summary`, `#masking-summary` itd.) **nie** dostają
  `data-i18n`, żeby statyczne tłumaczenie nie nadpisało wyliczonych treści.

### Dynamiczne komunikaty

- Literały widoczne dla użytkownika w `app.js` przechodzą przez
  `t(klucz, uiLang, params)`; liczby mnogie przez `plural(uiLang, n, ...)`.
- **Incydenty**: `detectIncidents` zwraca dane strukturalne
  (`{severity, kind: 'bruteForce'|'successAfterFailures', ip, count}`) plus
  dotychczasowe `headline`/`detail` (PL, dla kompatybilności testów); nowa
  funkcja `incidentText(incident, lang)` buduje tekst dla UI, wydruku i raportów.
  Dzięki temu cache analizy (kluczowany tylko widokiem) nie zależy od języka.
- **Chipy wag** używają `severityLabelsEn` w trybie EN (dziś zawsze PL).
- **Błędy AI** (`ai.js`) też są lokalizowane: `t()` z językiem z konfiguracji
  (domyślnie PL).
- **Motyw**: przycisk używa `t()` (dziś po każdym przełączeniu wraca do PL).
- **Placeholder pola logów**: `defaultInputPlaceholder` jest liczony z `t()`
  przy zmianie języka, a nie raz przy starcie; `showInputText`/`resetInputField`
  używają bieżącego placeholdera.
- **Panele nieobświeżane przez `refresh()`** są odświeżane jawnie po zmianie
  języka: reguły (klucz widoku dostaje `uiLang`), maskowanie
  (`renderMaskingPanel()`). Świadomy kompromis: zmiana języka w trakcie edycji
  reguły zamyła edytor i gubi wpisany tekst - języki zmienia się rzadko, a
  strzeżenie stanu edytora było projektowane dla zmian wyszukiwania, nie języka.
- Komunikaty statusów (plik/API/AI) zostają w języku z chwili akcji - to
  świadoma granica.

### Testy

- `tests/i18n.test.js` (dodany do `tests/run.js`): kompletność słownika
  (każdy klucz PL ma EN i odwrotnie), interpolacja parametrów, liczby mnogie
  PL/EN (`plural`), fallback na PL.
- Testy incydentów: strukturalne pola `kind/ip/count` oraz `incidentText`
  PL/EN.
- Pełny `node tests/run.js`.
- Smoke w przeglądarce: przełączenie na English i sprawdzenie próbki etykiet
  (nagłówek, przycisk „Wyjaśnij”, wyszukiwarka, panel maskowania, eksporty,
  przycisk motywu), przełączenie z powrotem na Polski, 0 błędów konsoli.

## Decyzje podjęte

- Podejście A (słownik + `data-i18n`).
- Język nie jest zapamiętywany - użytkownik nie poprosił o rozszerzenie
  dozwolonych kluczy `localStorage`, a specyfikacja prywatności je ogranicza.
- PL zostaje językiem źródłowym słownika.
- Incydenty i błędy AI są lokalizowane przez `t()`/`incidentText`, nie przez
  duplikowanie całych bloków tekstu.

## Co zostaje wykonawcy

- Nazwy kluczy i mechaniczne podpięcie każdego stringa.
- Kolejność commitów (grupy funkcjonalne, każda z zielonymi testami).
