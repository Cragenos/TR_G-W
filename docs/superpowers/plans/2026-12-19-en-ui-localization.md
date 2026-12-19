# Pełna lokalizacja interfejsu na angielski - plan implementacji

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Cały interfejs aplikacji przełącza się na angielski po wybraniu English, a domyślnym i źródłowym językiem pozostaje polski.

**Architecture:** Nowy `i18n.js` (klasyczny skrypt + moduł dla Node) trzyma słownik PL/EN i funkcje `t()`, `plural()`, `applyStaticTranslations()`. Statyczny HTML dostaje atrybuty `data-i18n*`, a dynamiczne komunikaty w `app.js`/`ai.js` przechodzą przez `t()` z bieżącym językiem. Przełączenie języka najpierw tłumaczy statyczne napisy, potem odświeża dynamiczne widoki.

**Tech Stack:** Czysty JavaScript (ES2020+) w przeglądarce z `file://` i w Node 18+ (bez zależności), testy własnym harnessem `tests/assert.js`.

**Spec:** `docs/superpowers/specs/2026-12-19-en-ui-localization-design.md`

## Global Constraints

- Bez buildu i bez zależności; aplikacja musi działać z `file://` jako klasyczne `<script>`.
- `localStorage` może trzymać wyłącznie `theme`, `customRules`, `maskingSettings` - **język nie jest zapamiętywany**, startuje zawsze jako `pl`.
- Polski jest językiem źródłowym słownika: każdy klucz musi mieć PL i EN, a brak klucza EN spada na PL.
- `data-i18n` wolno zakładać tylko na elementy zawierające wyłącznie tekst; etykiety opakowujące kontrolki dostają `<span data-i18n>` na sam tekst.
- `applyStaticTranslations(lang)` wykonuje się **przed** `refresh()`; elementy z tekstem dynamicznym nie mogą mieć `data-i18n`.
- `i18n.js` nie może deklarować nazw, które już istnieją w `app.js`/`ai.js` (wspólny zakres globalny): `I18N`, `t`, `plural`, `applyStaticTranslations` są zarezerwowane dla niego.
- Każda zmiana zachowania: test RED → implementacja GREEN → pełny `node tests/run.js` → smoke w przeglądarce → commit.
- Wszystkie dotychczasowe testy muszą dalej przechodzić (punkt wyjścia: 191 passed, 0 failed).
- Końce linii: `app.js`, `parser.js`, `index.html` używają CRLF w repo, `tests/app.test.js`, `ai.js`, `mask.js`, `styles.css`, `README.md` LF - zachować przy edycji.

## Review Focus

- Przełączenie języka przy aktywnej frazie/wyszukiwaniu lub filtrach: statyczne tłumaczenie nie może nadpisać dynamicznych liczników (`#summary-counts`, `#unparsed-title`, `#rules-summary`, `#masking-summary`).
- Przełączenie języka przy wczytanym dużym logu (>1 MB, ukryta treść w pamięci): zmiana placeholdera nie może zgubić ukrytego logu.
- Podwójny właściciel tekstu: element z tekstem pisanym w runtime nie może mieć `data-i18n`.
- Liczby mnogie w EN: brak wycieków „2 zdarzenia” po angielsku (1 event vs 2 events).
- Spójność języka incydentów, wydruku i eksportów po przełączeniu na EN, mimo cache analizy kluczowanego tylko widokiem.
- Atrybuty `title`/`aria-label`/`placeholder` z długimi podpowiedziami - muszą się tłumaczyć razem z widocznym tekstem.

## Struktura plików

- `i18n.js` (nowy) - słownik PL/EN + `t`, `plural`, `applyStaticTranslations`; jeden właściciel mechanizmu.
- `tests/i18n.test.js` (nowy) - kompletność słownika, interpolacja, liczby mnogie, podmiana w DOM-lite, klucze z `index.html`.
- `tests/run.js` - dopisanie `require('./i18n.test.js')`.
- `index.html` - `<script src="i18n.js">` jako pierwszy skrypt + atrybuty `data-i18n*`.
- `app.js` - użycie `t()`/`plural()`, kolejność przełączania języka, odświeżanie paneli, strukturalne incydenty + `incidentText`, przycisk motywu i placeholder.
- `ai.js` - angielskie komunikaty błędów przez `t()`.
- `tests/app.test.js` - incydenty strukturalne, `incidentText`, `plural` w `maskingSummaryText`, `pluralPL` bez zmian.
- `tests/ai.test.js` - angielskie komunikaty błędów.
- `README.md` - nota o pełnym EN.
- `docs/superpowers/specs/2026-12-19-en-ui-localization-design.md` - doprecyzowany kontrakt `plural`.

---

### Task 1: Rdzeń i18n

**Files:**
- Create: `i18n.js`, `tests/i18n.test.js`
- Modify: `tests/run.js`, `index.html` (tylko `<script src="i18n.js"></script>` przed `rules.js`)

**Interfaces:**
- Produces: `I18N` (obiekt `{pl: {key: text}, en: {...}}`), `t(key, lang = 'pl', params = {}) -> string`, `plural(lang, n, forms) -> string`, `applyStaticTranslations(lang, root = document) -> void`.

**Kontrakt `plural`:** `forms` jest kluczowany językiem: `{ pl: { one, few, many }, en: { one, other } }`. PL: `n === 1` → `one`; `n % 10` w 2–4 i `n % 100` poza 12–14 → `few`; inaczej `many`. EN: `n === 1` → `one`, inaczej `other` (fallback: `many`, potem `one`). Brak form dla języka → formy `pl`.

**Kontrakt `applyStaticTranslations`:** podmienia `textContent` dla `[data-i18n]`, oraz atrybuty dla `[data-i18n-placeholder]`, `[data-i18n-title]`, `[data-i18n-aria-label]`. Nie używa `innerHTML`. Gdy `root` nie jest podany, bierze `document` (jeśli istnieje).

- [ ] **Step 1: Napisz testy (RED)**

```js
// tests/i18n.test.js
const fs = require('fs');
const path = require('path');
const { test, assertEqual, assertDeepEqual, assertTrue } = require('./assert.js');
const { I18N, t, plural, applyStaticTranslations } = require('../i18n.js');

function fakeElement(attributes) {
  const attrs = { ...attributes };
  return {
    textContent: '',
    getAttribute: (name) => (name in attrs ? attrs[name] : null),
    setAttribute: (name, value) => { attrs[name] = value; },
    read: (name) => attrs[name],
  };
}

function fakeRoot(map) {
  return { querySelectorAll: (selector) => map[selector] || [] };
}

test('i18n: every key exists in both languages with a non-empty value', () => {
  const pl = Object.keys(I18N.pl).sort();
  const en = Object.keys(I18N.en).sort();
  assertDeepEqual(en, pl);
  for (const lang of ['pl', 'en']) {
    for (const [key, value] of Object.entries(I18N[lang])) {
      assertTrue(typeof value === 'string' && value.trim().length > 0, `${lang}:${key}`);
    }
  }
});

test('i18n: t interpolates params and falls back to Polish', () => {
  assertEqual(t('test.greeting', 'en', { name: 'Ala' }), 'Hello Ala!');
  assertEqual(t('test.greeting', 'pl', { name: 'Ala' }), 'Cześć Ala!');
  assertEqual(t('missing.key.only.in.pl', 'en'), 'Tylko po polsku');
  assertEqual(t('missing.key.everywhere', 'en'), 'missing.key.everywhere');
});

test('i18n: plural picks Polish and English forms', () => {
  const forms = {
    pl: { one: 'zdarzenie', few: 'zdarzenia', many: 'zdarzeń' },
    en: { one: 'event', other: 'events' },
  };
  assertEqual(plural('pl', 1, forms), 'zdarzenie');
  assertEqual(plural('pl', 3, forms), 'zdarzenia');
  assertEqual(plural('pl', 12, forms), 'zdarzeń');
  assertEqual(plural('pl', 22, forms), 'zdarzenia');
  assertEqual(plural('pl', 5, forms), 'zdarzeń');
  assertEqual(plural('en', 1, forms), 'event');
  assertEqual(plural('en', 0, forms), 'events');
  assertEqual(plural('en', 3, forms), 'events');
  assertEqual(plural('de', 3, forms), 'zdarzenia');
});

test('i18n: applyStaticTranslations swaps text and attributes on a root', () => {
  const text = fakeElement({ 'data-i18n': 'app.title' });
  const input = fakeElement({ 'data-i18n-placeholder': 'input.placeholder', placeholder: 'PL' });
  const titled = fakeElement({ 'data-i18n-title': 'search.queryTitle', title: 'PL' });
  const labelled = fakeElement({ 'data-i18n-aria-label': 'header.themeToggle', 'aria-label': 'PL' });
  applyStaticTranslations('en', fakeRoot({
    '[data-i18n]': [text],
    '[data-i18n-placeholder]': [input],
    '[data-i18n-title]': [titled],
    '[data-i18n-aria-label]': [labelled],
  }));
  assertEqual(text.textContent, I18N.en['app.title']);
  assertEqual(input.read('placeholder'), I18N.en['input.placeholder']);
  assertEqual(titled.read('title'), I18N.en['search.queryTitle']);
  assertEqual(labelled.read('aria-label'), I18N.en['header.themeToggle']);
});

test('i18n: every data-i18n key used in index.html exists in the dictionary', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  const used = [...html.matchAll(/data-i18n(?:-[a-z-]+)?="([^"]+)"/g)].map((m) => m[1]);
  for (const key of used) assertTrue(I18N.pl[key] !== undefined, key);
});
```

- [ ] **Step 2: Uruchom testy i zobacz, że nie przechodzą**

Run: `node tests/run.js` (po dopisaniu `require('./i18n.test.js');` do `tests/run.js`)
Expected: FAIL - `Cannot find module '../i18n.js'`.

- [ ] **Step 3: Zaimplementuj `i18n.js`**

Wzoruj się na wzorcu dual-env z `mask.js` (`typeof module !== 'undefined' && module.exports`). Startowy słownik musi zawierać klucze używane w testach i już teraz klucze nagłówka/wejścia, których użyją kolejne zadania:

```js
const I18N = {
  pl: {
    'app.title': 'Translator logów Graylog / Wazuh',
    'test.greeting': 'Cześć {name}!',
    'missing.key.only.in.pl': 'Tylko po polsku',
  },
  en: {
    'app.title': 'Graylog / Wazuh log translator',
    'test.greeting': 'Hello {name}!',
  },
};
```

`t(key, lang, params)` wybiera słownik języka, potem `I18N.pl`, potem sam klucz, i podstawia `{name}` z `params`. `applyStaticTranslations` iteruje cztery selektory jak w teście.

- [ ] **Step 4: Uruchom testy i zobacz, że przechodzą**

Run: `node tests/run.js`
Expected: PASS (wszystkie dotychczasowe + 5 nowych).

- [ ] **Step 5: Commit**

```bash
git add i18n.js tests/i18n.test.js tests/run.js index.html
git commit -m "feat: add i18n core with PL/EN dictionary"
```

---

### Task 2: Nagłówek, motyw i przełącznik języka

**Files:**
- Modify: `index.html` (nagłówek: `h1`, subtitle, `lang-select` title, theme-toggle), `app.js` (`applyTheme`, obsługa `lang-select`, `init`).

**Interfaces:**
- Consumes: `t`, `applyStaticTranslations` z Task 1.
- Produces: wzorzec obsługi języka, do którego kolejne zadania dopisują odświeżanie paneli:

```js
document.getElementById('lang-select').addEventListener('change', (e) => {
  uiLang = e.target.value;
  applyStaticTranslations(uiLang);
  document.documentElement.lang = uiLang;
  document.title = t('app.title', uiLang);
  refresh();
});
```

- `applyTheme(theme)` ustawia tekst przycisku przez `t(theme === 'dark' ? 'header.themeLight' : 'header.themeDark', uiLang)`.

- [ ] **Step 1: Dodaj atrybuty w `index.html`**

`h1` → `data-i18n="header.title"`, subtitle → `data-i18n="header.subtitle"`, `lang-select` → `data-i18n-title="header.langTitle"`, `theme-toggle` → `data-i18n-aria-label="header.themeToggle"` (tekst przycisku ustawia JS). Dopisz brakujące klucze do obu języków.

- [ ] **Step 2: Zaktualizuj `applyTheme` i obsługę języka w `app.js`**

Jak w Interfaces; przy starcie `init()` woła też `applyStaticTranslations(uiLang)` przed pierwszym `refresh()` (wystarczy w obsłudze zdarzenia + raz w `initTheme`/`init`).

- [ ] **Step 3: Weryfikacja w przeglądarce**

Otwórz nową kartę `index.html`, przełącz select na `English`, sprawdź w snapshocie, że nagłówek i podtytuł są po angielsku, a przycisk motywu aktualizuje tekst w obu językach. Wróć na `Polski`.
Expected: teksty się przełączają; `tools.browser.console` (level `error`) = 0.

- [ ] **Step 4: Pełne testy i commit**

Run: `node tests/run.js` → PASS.

```bash
git add index.html app.js
git commit -m "feat: localize header, theme button and language switch"
```

---

### Task 3: Sekcja wejścia i panel maskowania

**Files:**
- Modify: `index.html` (textarea placeholder, przyciski Wyjaśnij/Wczytaj plik/Wyczyść, limit pliku, panel masking-settings), `app.js` (`showInputText`, `resetInputField`, `maskingSummaryText`, obsługa języka).

**Interfaces:**
- Produces: `maskingSummaryText(settings, lang = 'pl')` - domyślny PL zachowuje istniejące wywołania i testy; UI przekazuje `uiLang`.
- Produces: `defaultInputPlaceholder` jest liczone z `t('input.placeholder', uiLang)` przy zmianie języka (jeśli pole jest puste i nie ma ukrytego logu, placeholder jest od razu ustawiany).

- [ ] **Step 1: Dopisz test (RED) na EN w podsumowaniu maskowania**

```js
// tests/app.test.js
test('masking panel summary describes active categories in English', () => {
  const settings = { ...MASKING_DEFAULTS, ips: true };
  assertEqual(maskingSummaryText(settings, 'en'), 'Sensitive data masking (enabled: passwords, tokens, e-mails, IP addresses)');
  assertEqual(maskingSummaryText({ ...MASKING_DEFAULTS, enabled: false }, 'en'), 'Sensitive data masking (disabled)');
});
```

(Oczekiwany dokładny tekst EN ustala implementator słownika; jeśli wybierzesz inne brzmienie, zaktualizuj asercję zgodnie z kluczem `masking.summary*`.)

- [ ] **Step 2: Uruchom i zobacz FAIL** (funkcja ignoruje drugi argument)

- [ ] **Step 3: Zaimplementuj**

`maskingSummaryText` używa `t()` i `plural(uiLang, …)`; `showInputText`/`resetInputField` biorą placeholder z `defaultInputPlaceholder`; w obsłudze zmiany języka przelicz placeholder i wywołaj `renderMaskingPanel()`.

- [ ] **Step 4: Pełne testy → PASS**, potem smoke w przeglądarce (EN: etykiety paneli po angielsku; duży log nadal w pamięci po przełączeniu języka; 0 błędów konsoli).

- [ ] **Step 5: Commit**

```bash
git add index.html app.js tests/app.test.js
git commit -m "feat: localize input section and masking panel"
```

---

### Task 4: Panele AI i importu API

**Files:**
- Modify: `index.html` (ai-settings, api-import), `app.js` (teksty przycisków/statusów generowane w UI).

- [ ] **Step 1: Dodaj atrybuty `data-i18n*` w obu panelach** (etykiety pól, przyciski, podpowiedzi, tytuły). Opcje providerów (`AI_PROVIDERS`) są już angielskie - nie tłumaczyć. Dopisz klucze PL/EN.
- [ ] **Step 2: Zamień literały dynamiczne w `fetchFromApi`, `initAISummary`, formularzu AI na `t(…, uiLang, …)`** (parametry: liczby stron/linii, limity).
- [ ] **Step 3: Pełne testy → PASS**, smoke: EN paneli AI i API, 0 błędów konsoli.
- [ ] **Step 4: Commit**

```bash
git add index.html app.js
git commit -m "feat: localize AI and API panels"
```

---

### Task 5: Pasek wyszukiwania, chipy, sortowanie, czas i statystyki

**Files:**
- Modify: `index.html` (query + title, tylko ważne, grupuj, sort options, time filter, hint, stats headings), `app.js` (`renderChips` - etykiety wag wg języka, `updateQueryError`, `renderStats` - osie czasu już są językowe).

- [ ] **Step 1: Atrybuty `data-i18n*`** w wymienionych elementach; `option` sortowania też. Hint z `<code>` podziel na spany.
- [ ] **Step 2: `renderChips` używa `uiLang === 'en' ? severityLabelsEn : severityLabels`** dla chipów wag (reszta chipów to wartości z logu - bez tłumaczenia).
- [ ] **Step 3: `updateQueryError` i etykiety zakresu czasu przez `t()`**.
- [ ] **Step 4: Pełne testy → PASS**, smoke: EN przy aktywnym zapytaniu, chipie i filtrze czasu; 0 błędów konsoli.
- [ ] **Step 5: Commit**

```bash
git add index.html app.js
git commit -m "feat: localize search bar, chips and stats headings"
```

---

### Task 6: Strukturalne incydenty i `incidentText`

**Files:**
- Modify: `app.js` (`detectIncidents`, nowa `incidentText`, `renderIncidents`, `buildMarkdownReport`, `printReportItems`), `tests/app.test.js`.

**Interfaces:**
- Produces: `detectIncidents(events) -> Array<{severity, kind: 'bruteForce'|'successAfterFailures', ip, count, windowed?: boolean, headline, detail}>` - `headline`/`detail` pozostają polskie jak dziś (kompatybilność).
- Produces: `incidentText(incident, lang = 'pl') -> {headline, detail}`.

- [ ] **Step 1: Test RED**

```js
test('incidents carry structured fields and translate to English', () => {
  const evs = Array.from({ length: 6 }, () => makeEvent({ ip: '10.0.0.7', rule: { groups: ['authentication_failed'] } }));
  evs.push(makeEvent({ ip: '10.0.0.7', rule: { groups: ['authentication_success'] } }));
  const incidents = detectIncidents(evs);
  const brute = incidents.find((i) => i.kind === 'bruteForce');
  assertEqual(brute.ip, '10.0.0.7');
  assertEqual(brute.count, 6);
  const success = incidents.find((i) => i.kind === 'successAfterFailures');
  assertEqual(success.count, 6);
  assertTrue(incidentText(success, 'pl').headline.includes('Możliwy udany atak'));
  assertTrue(incidentText(success, 'en').headline.includes('Possible successful attack'));
  assertTrue(incidentText(brute, 'en').detail.includes('10.0.0.7'));
});
```

- [ ] **Step 2: FAIL** (`incidentText is not a function` / brak `kind`).
- [ ] **Step 3: Implementacja** - dodaj pola strukturalne przy tworzeniu incydentów (brute: `count` = liczba prób w oknie lub łączna, `windowed` = czy użyto okna; success: `count` = liczba wcześniejszych nieudanych). `incidentText` dla `pl` zwraca zapisane `headline`/`detail`, dla `en` buduje tekst z `t()` z parametrami `{ip}`, `{count}`.
- [ ] **Step 4: Podmień konsumentów** - `renderIncidents`, sekcja w `buildMarkdownReport` (z jej `lang`) i `printReportItems` używają `incidentText(incident, lang)`.
- [ ] **Step 5: Pełne testy → PASS**, smoke: kosz EN z incydentem, raport MD EN z sekcją „Incidents”. 0 błędów konsoli.
- [ ] **Step 6: Commit**

```bash
git add app.js tests/app.test.js
git commit -m "feat: structured incidents with English text"
```

---

### Task 7: Angielskie błędy AI w `ai.js`

**Files:**
- Modify: `ai.js`, `tests/ai.test.js`.

**Interfaces:**
- Consumes: `t` z `i18n.js` (w Node przez `require('./i18n.js')` w wzorcu dual-env; w przeglądarce `i18n.js` jest ładowany przed `ai.js`).
- Produces: komunikaty błędów w języku `resolved.lang` (domyślnie PL - istniejące polskie testy muszą dalej przechodzić).

- [ ] **Step 1: Test RED**

```js
test('ai: english config gets english error messages', async () => {
  const fakeFetch = async () => { throw new TypeError('fetch failed'); };
  let err = null;
  try {
    await explainWithAI(makeEvent({}), explainEvent(makeEvent({})), { endpoint: 'http://x/v1', model: 'm', lang: 'en', retryDelayMs: 0 }, fakeFetch);
  } catch (e) { err = e; }
  assertMatch(err.message, /Could not reach the model/);
});
```

- [ ] **Step 2: FAIL** (komunikat polski).
- [ ] **Step 3: Implementacja** - każdy literał błędu w `chatCompletion` (`timeout`, `cancelled`, `connect`, `http`, `bad json`, `empty`) → `t('ai.error.<nazwa>', resolved.lang, { status })`. Polskie wartości w słowniku muszą być identyczne z dzisiejszymi (testy PL asercjonują tekst).
- [ ] **Step 4: Pełne testy → PASS**, smoke AI EN w przeglądarce (błąd sieci pokazuje komunikat EN).
- [ ] **Step 5: Commit**

```bash
git add ai.js tests/ai.test.js i18n.js
git commit -m "feat: localize AI error messages"
```

---

### Task 8: Dynamiczne komunikaty w `app.js` (wyszukiwanie, nierozpoznane, reguły, eksporty)

**Files:**
- Modify: `app.js` (rodzina `updateQueryError`, `appendUnparsedBatch`, `renderUnparsedSection`/`renderRulesPanel`/`renderRuleEditor`, `exportCustomRules`/`importCustomRulesFile`, `summaryCountsText`, `export*` statusy), `tests/app.test.js`.

- [ ] **Step 1: Inwentaryzacja** - `Select-String` po polskich literałach w `app.js`; każdy widoczny dla użytkownika dostaje klucz `t()`. Pomiń: treści z logów, etykiety z `explain.js`/`rules.js`/`mask.js` (już PL/EN), komentarze.
- [ ] **Step 2: `summaryCountsText`** przyjmuje `lang` (domyślnie `pl`, by testy PL zostały zielone) i używa `plural(lang, …)`; test EN:

```js
test('summary counts text in English', () => {
  const counts = { total: 3, important: 1 };
  assertEqual(summaryCountsText(counts, 2, 1, 'en'), '3 events · 1 needs attention · showing 1 of 3 · 2 unparsed lines');
});
```

(Dokładne brzmienie EN ustanawia słownik; zaktualizuj asercję do kluczy.)

- [ ] **Step 3: Podmień literały na `t(…, uiLang)`** i dopisz klucze do słownika.
- [ ] **Step 4: Klucz panelu reguł** dostaje `uiLang` (`rulesPanelViewKey`), żeby etykiety panelu przełączały się z językiem.
- [ ] **Step 5: Pełne testy → PASS**, smoke: EN przy nierozpoznanych liniach, panelu reguł i eksportach; 0 błędów konsoli.
- [ ] **Step 6: Commit**

```bash
git add app.js tests/app.test.js i18n.js
git commit -m "feat: localize dynamic messages in search, rules and exports"
```

---

### Task 9: Statusy plików/API/AI/maskowania + finalny smoke i README

**Files:**
- Modify: `app.js` (statusy `file-status`, `api-status`, `ai-summary-result`, `masking-status`, `rules-status`, komunikaty potwierdzeń), `README.md`, `docs/superpowers/specs/2026-12-19-en-ui-localization-design.md` (kontrakt `plural` kluczowany językiem).

- [ ] **Step 1: Podmień pozostałe literały statusów na `t()`** (parametry: nazwa pliku, liczby linii, błąd).
- [ ] **Step 2: Pełne testy → PASS** (`node tests/run.js`, oczekiwane wszystkie zielone).
- [ ] **Step 3: Finalny smoke w przeglądarce** (nowa karta):
  1. przełącz na English,
  2. wczytaj mieszany log (syslog + access log + JSON),
  3. wpisz frazę, ustaw chip, zakres czasu, wyłącz grupowanie,
  4. pobierz raport MD i CSV, podejrzyj treść przez `URL.createObjectURL`,
  5. przełącz na Polski i sprawdź nagłówek,
  6. `tools.browser.console` (level `error`) = 0.

- [ ] **Step 4: README** - nota, że interfejs ma pełną wersję EN (język nie jest zapamiętywany).
- [ ] **Step 5: Commit**

```bash
git add app.js README.md docs/superpowers/specs/2026-12-19-en-ui-localization-design.md
git commit -m "feat: finish English UI localization"
```

---

## Self-review

- Spec coverage: mechanizm (Task 1), HTML (Task 2/3/4/5), dynamiczne komunikaty (Task 3/4/5/8/9), incydenty (Task 6), błędy AI (Task 7), panele stanowe (Task 2/3/8), placeholder (Task 3), testy kompletności (Task 1), smoke (każde zadanie + finalny Task 9).
- Klucze i typy spójne: `t(key, lang, params)`, `plural(lang, n, forms)` z formami per język, `incidentText(incident, lang)`, `maskingSummaryText(settings, lang)`, `summaryCountsText(counts, unparsed, shown, lang)`.
- `pluralPL` pozostaje nietknięta (eksportowana i testowana) - nowe miejsca używają `plural`.
