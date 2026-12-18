# Maskowanie danych wrażliwych - plan implementacji

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Dodać do translatora logów maskowanie haseł, tokenów, e-maili i opcjonalnie adresów IP w kartach, incydentach, eksporcie, wydruku i zapytaniach AI, z numerowanymi placeholderami i własnymi wzorcami regex.

**Architecture:** Nowy czysty moduł `mask.js` (skrypt klasyczny, testowany w Node) udostępnia ustawienia, walidację i `createMasker`. Aplikacja nadal parsuje, grupuje, liczy statystyki i wyszukuje na oryginalnych danych; masker jest używany dopiero przy budowaniu tekstu dla użytkownika, eksportu i promptów AI. `ai.js` dostaje opcjonalny `maskText`, a `app.js` spina panel ustawień, cache i odświeżanie widoku.

**Tech Stack:** HTML, CSS, JavaScript (ES2020, skrypty klasyczne), Node.js wyłącznie jako runner testów. Zero zależności i zero build-stepu.

**Spec:** `docs/superpowers/specs/2026-12-18-sensitive-data-masking-design.md`

## Global Constraints

- Zero zależności runtime i zero build-stepu; aplikacja działa z `file://` po podwójnym kliknięciu `index.html`.
- Skrypty klasyczne, bez ES modules. Każdy plik JS kończy się guardem `if (typeof module !== 'undefined' && module.exports) { module.exports = {...}; }`.
- UI i komunikaty po polsku, prostym językiem. Placeholdery: PL `[HASŁO-1]`, `[TOKEN-1]`, `[E-MAIL-1]`, `[IP-1]`, `[WŁASNE-1]`; EN `[PASSWORD-1]`, `[TOKEN-1]`, `[EMAIL-1]`, `[IP-1]`, `[CUSTOM-1]`.
- Domyślne ustawienia: `enabled: true`, `secrets: true`, `tokens: true`, `emails: true`, `ips: false`, `customPatterns: []`.
- Maskowanie dotyczy tylko wyjścia: kart, incydentów, nierozpoznanych linii, etykiet hostów/chipów, eksportu Markdown, wydruku/PDF i zapytań AI. Parser, grupowanie, statystyki, wykrywanie incydentów i wyszukiwarka pracują na oryginale.
- Ta sama wartość w obrębie jednego logu ma ten sam numer placeholdera; różne wartości mają różne numery. Nowy log, zmiana ustawień lub języka resetuje numerację.
- `localStorage` przechowuje wyłącznie `theme`, `customRules` i nowy `maskingSettings`. Nigdy logi, odpowiedzi AI ani zamaskowane teksty.
- Własne reguły wyjaśnień i ich eksport pozostają konfiguracją użytkownika; panel dostaje uwagę, że reguła zapisuje oryginalny fragment linii.
- Testy: `node tests/run.js` musi przechodzić w całości; dotychczasowe 102 testy nie mogą się zepsuć.
- Praca na gałęzi `feature/sensitive-data-masking` od `master`. Każde polecenie git: `git -c safe.directory=F:/TGZ ...`; commit z `-c user.name="OpenCode" -c user.email="opencode@localhost"`.

## Review Focus

1. Sekret ze spacjami w cudzysłowie (`password: "moje hasło"`) - cała wartość musi zniknąć, nie tylko pierwszy wyraz; test w Task 2.
2. Data, godzina i wersja podobne do IP (`2026.12.06`, `12:34:56`, `999.1.2.3`) - przy włączonym maskowaniu IP nie mogą zostać zamaskowane; test w Task 3.
3. Ta sama wartość w kilku miejscach (karta, eksport, AI) musi mieć ten sam numer, a różne wartości różne; testy w Task 1, 2, 3 i 5.
4. Wyszukiwanie po oryginalnym IP/e-mailu nadal działa, choć wynik pokazuje placeholder; test przeglądarkowy w Task 7.
5. Podsumowanie AI obcina pierwszą linię do 300 znaków - maskowanie musi być wykonane przed obcięciem, żeby sekret na granicy nie wyciekł; test w Task 4.
6. Niepoprawny lub zbyt długi własny regex nie może wywalić aplikacji; test w Task 1 i sprawdzenie UI w Task 6.

---

### Task 1: Ustawienia maskowania i szkielet maskera

**Files:**
- Create: `mask.js`
- Create: `tests/mask.test.js`
- Modify: `tests/run.js`

**Interfaces:**
- Produces: `MASKING_DEFAULTS`, `MASKING_SETTINGS_KEY = 'maskingSettings'`, `MAX_CUSTOM_PATTERNS = 20`, `MAX_MASK_PATTERN_LENGTH = 200`, `MAX_MASK_LABEL_LENGTH = 24`.
- Produces: `sanitizeMaskingSettings(value) -> {enabled: boolean, secrets: boolean, tokens: boolean, emails: boolean, ips: boolean, customPatterns: Array<{pattern: string, label: string}>}`.
- Produces: `maskingSettingsKey(settings) -> string` (stabilny JSON po sanitacji).
- Produces: `isValidMaskingPattern(pattern) -> boolean`.
- Produces: `createMasker(settings, lang = 'pl') -> {enabled: boolean, key: string, mask(text: string): string}`.
- `createMasker` w tym zadaniu obsługuje tylko własne wzorce i numerację; kategorie wbudowane dochodzą w Task 2 i 3.

- [ ] **Step 1: Utwórz gałąź roboczą**

Run:
```bash
git -c safe.directory=F:/TGZ status --short --branch
git -c safe.directory=F:/TGZ checkout -b feature/sensitive-data-masking
```
Expected: czyste drzewo, nowa gałąź `feature/sensitive-data-masking`.

- [ ] **Step 2: Napisz failing testy ustawień i własnych wzorców**

W `tests/mask.test.js`:

```js
const { test, assertEqual, assertDeepEqual, assertTrue, assertMatch } = require('./assert.js');
const {
  MASKING_DEFAULTS,
  MASKING_SETTINGS_KEY,
  MAX_CUSTOM_PATTERNS,
  sanitizeMaskingSettings,
  maskingSettingsKey,
  isValidMaskingPattern,
  createMasker,
} = require('../mask.js');

test('mask: defaults match the agreed privacy settings', () => {
  assertEqual(MASKING_SETTINGS_KEY, 'maskingSettings');
  assertDeepEqual(MASKING_DEFAULTS, {
    enabled: true,
    secrets: true,
    tokens: true,
    emails: true,
    ips: false,
    customPatterns: [],
  });
  assertDeepEqual(sanitizeMaskingSettings(null), MASKING_DEFAULTS);
  assertEqual(sanitizeMaskingSettings({ enabled: false }).enabled, false);
  assertEqual(sanitizeMaskingSettings({ ips: true }).ips, true);
  assertEqual(sanitizeMaskingSettings({ customPatterns: 'x' }).customPatterns.length, 0);
});

test('mask: custom patterns are validated, trimmed, deduplicated and capped', () => {
  assertEqual(isValidMaskingPattern('\\b\\d{16}\\b'), true);
  assertEqual(isValidMaskingPattern('['), false);
  assertEqual(isValidMaskingPattern(''), false);
  assertEqual(isValidMaskingPattern('x'.repeat(201)), false);
  const settings = sanitizeMaskingSettings({
    customPatterns: [
      { pattern: '\\b\\d{16}\\b', label: ' Karta ' },
      { pattern: '\\b\\d{16}\\b', label: 'DUP' },
      { pattern: '[', label: 'ZLE' },
      { pattern: 'x'.repeat(201), label: 'DLUGI' },
    ],
  });
  assertEqual(settings.customPatterns.length, 1);
  assertEqual(settings.customPatterns[0].pattern, '\\b\\d{16}\\b');
  assertEqual(settings.customPatterns[0].label, 'KARTA');
  const many = sanitizeMaskingSettings({
    customPatterns: Array.from({ length: 25 }, (_, i) => ({ pattern: `X-${i}`, label: 'X' })),
  });
  assertEqual(many.customPatterns.length, MAX_CUSTOM_PATTERNS);
});

test('mask: settings key is stable and changes with settings', () => {
  const a = maskingSettingsKey({ ...MASKING_DEFAULTS, customPatterns: [{ pattern: '\\d+', label: 'X' }] });
  const b = maskingSettingsKey({ ...MASKING_DEFAULTS, customPatterns: [{ pattern: '\\d+', label: 'X' }] });
  assertEqual(a, b);
  assertTrue(a !== maskingSettingsKey({ ...MASKING_DEFAULTS, ips: true }));
});

test('mask: custom patterns get numbered placeholders and stay consistent', () => {
  const settings = {
    ...MASKING_DEFAULTS,
    secrets: false,
    tokens: false,
    emails: false,
    customPatterns: [{ pattern: '\\bK-\\d+\\b', label: 'KARTA' }],
  };
  const masker = createMasker(settings);
  assertEqual(masker.enabled, true);
  assertEqual(masker.mask('K-123 i K-123, K-456'), '[KARTA-1] i [KARTA-1], [KARTA-2]');
  assertEqual(masker.mask('K-123'), '[KARTA-1]');
  assertEqual(createMasker({ ...MASKING_DEFAULTS, enabled: false }).mask('password=x'), 'password=x');
  assertEqual(createMasker({ ...MASKING_DEFAULTS, secrets: false, tokens: false, emails: false }).mask('password=x'), 'password=x');
  const pl = createMasker(settings, 'pl');
  const en = createMasker(settings, 'en');
  assertTrue(pl.key !== en.key);
});
```

W `tests/run.js` dodaj `require('./mask.test.js');` po `require('./ai.test.js');`.

- [ ] **Step 3: Uruchom testy, żeby zobaczyć porażkę**

Run: `node tests/run.js`
Expected: FAIL z błędem braku modułu `../mask.js` (lub brak eksportów).

- [ ] **Step 4: Zaimplementuj `mask.js` (ustawienia, walidacja, własne wzorce)**

W `mask.js`:
- Zdefiniuj stałe i `MASK_LABELS`:
  ```js
  const MASK_LABELS = {
    pl: { secrets: 'HASŁO', tokens: 'TOKEN', emails: 'E-MAIL', ips: 'IP', custom: 'WŁASNE' },
    en: { secrets: 'PASSWORD', tokens: 'TOKEN', emails: 'EMAIL', ips: 'IP', custom: 'CUSTOM' },
  };
  ```
- `sanitizeMaskingSettings` ma zachować nowe booleany i przyciąć wzorce; brakujące pole `ips` = `false`, pozostałe brakujące kategorie = `true`, `enabled` = `true`.
- `sanitizeCustomPatterns` ma odrzucać niepoprawne i zduplikowane wzorce, przycinać `pattern`, normalizować etykietę (uppercase, spacje na `-`, bez nawiasów, maks. 24 znaki) i ograniczać do 20.
- `isValidMaskingPattern` ma sprawdzać niepusty string, długość ≤ 200 i `new RegExp(pattern, 'gi')` w `try/catch`.
- `maskingSettingsKey` = `JSON.stringify(sanitizeMaskingSettings(settings))`.
- `createMasker` ma:
  - sanitizować ustawienia i wybrać etykiety języka (`pl` dla wszystkiego innego niż `en`);
  - ustawić `enabled` na `settings.enabled && (secrets || tokens || emails || ips || customPatterns.length > 0)`;
  - ustawić `key` na `${maskingSettingsKey(settings)}|${lang}`;
  - skompilować własne wzorce z flagami `gi`;
  - mieć `tokenFor(kind, value)` z mapami `Map` i licznikami per kategoria;
  - mieć `customTokenFor(label, value)` z licznikiem per etykieta;
  - w `mask(text)` najpierw stosować własne wzorce (`label || labels.custom`), a jeśli `enabled` jest false lub tekst jest pusty, zwracać tekst bez zmian.
- Eksportuj wszystkie funkcje/stałe w guardzie Node.

- [ ] **Step 5: Uruchom testy, żeby sprawdzić, że przechodzą**

Run: `node tests/run.js`
Expected: wszystkie testy PASS, w tym nowe `mask: ...`.

- [ ] **Step 6: Commit**

```bash
git -c safe.directory=F:/TGZ add mask.js tests/mask.test.js tests/run.js
git -c safe.directory=F:/TGZ -c user.name="OpenCode" -c user.email="opencode@localhost" commit -m "feat: add masking settings and custom pattern engine"
```

---

### Task 2: Hasła, sekretne pola i tokeny

**Files:**
- Modify: `mask.js`
- Modify: `tests/mask.test.js`

**Interfaces:**
- Consumes: `createMasker`, `MASKING_DEFAULTS`, `sanitizeMaskingSettings` z Task 1.
- Produces: działające kategorie `secrets` i `tokens` w `masker.mask`.

- [ ] **Step 1: Dopisz failing testy haseł i tokenów**

Dopisz do `tests/mask.test.js`:

```js
test('mask: passwords are hidden with stable numbering', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  assertEqual(masker.mask('password=hunter2'), 'password=[HASŁO-1]');
  assertEqual(masker.mask('{"password":"hunter2","user":"root"}'), '{"password":"[HASŁO-1]","user":"root"}');
  assertEqual(masker.mask("passwd: 's3cret phrase'"), "passwd: '[HASŁO-2]'");
  assertEqual(masker.mask('password=[HASŁO-1]'), 'password=[HASŁO-1]');
  assertEqual(masker.mask('Cookie: session=abc; theme=dark'), 'Cookie: [HASŁO-3]');
  assertEqual(createMasker({ ...MASKING_DEFAULTS, secrets: false }).mask('password=hunter2'), 'password=hunter2');
});

test('mask: tokens, authorization headers and known key prefixes are hidden', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  assertEqual(masker.mask('Authorization: Bearer abc12345'), 'Authorization: Bearer [TOKEN-1]');
  assertEqual(masker.mask('api_key=sk-test12345678'), 'api_key=[TOKEN-2]');
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.signature123';
  assertEqual(masker.mask(`token=${jwt}`), 'token=[TOKEN-3]');
  assertEqual(masker.mask('sent Bearer abcdefgh123'), 'sent Bearer [TOKEN-4]');
  assertMatch(masker.mask('ghp_1234567890abcdefghij'), /^\[TOKEN-\d+\]$/);
  assertEqual(masker.mask('Authorization: Basic dXNlcjpwYXNz'), 'Authorization: Basic [TOKEN-6]');
  assertEqual(createMasker({ ...MASKING_DEFAULTS, tokens: false }).mask('api_key=sk-test12345678'), 'api_key=sk-test12345678');
});
```

Uwaga do numeracji: test `ghp_...` zwiększa licznik, więc `Basic` dostaje `TOKEN-6`; jeśli implementacja nada inny numer, popraw oczekiwany numer w teście tylko wtedy, gdy kolejność wywołań jest inna. Kolejność w teście jest wiążąca.

- [ ] **Step 2: Uruchom testy, żeby zobaczyć porażkę**

Run: `node tests/run.js`
Expected: FAIL na `mask: passwords ...` i `mask: tokens ...`.

- [ ] **Step 3: Zaimplementuj wzorce sekretów i tokenów**

W `mask.js` dodaj (kolejność działania: tokeny → sekrety):
- Tokeny:
  ```js
  const TOKEN_KV_RE = /(["']?\b(?:token|access[_-]?token|refresh[_-]?token|auth[_-]?token|api[_-]?key|apikey|authorization)\b["']?\s*[:=]\s*)(?:(Bearer|Basic)\s+)?(?:"([^"\n]*)"|'([^'\n]*)'|([^\s,;&}\]]+))/gi;
  const BEARER_RE = /(\bBearer\s+)([A-Za-z0-9._~+/=-]{8,})/gi;
  const BASIC_RE = /(\bBasic\s+)([A-Za-z0-9+/=]{8,})/gi;
  const JWT_RE = /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g;
  const KNOWN_TOKEN_RES = [
    /\bsk-[A-Za-z0-9_-]{8,}\b/g,
    /\bghp_[A-Za-z0-9]{20,}\b/g,
    /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
    /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    /\bAKIA[0-9A-Z]{16}\b/g,
    /\bAIza[0-9A-Za-z_-]{35}\b/g,
    /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
    /\bnpm_[A-Za-z0-9]{36}\b/g,
  ];
  ```
  W `TOKEN_KV_RE` zachowaj prefiks i ewentualny `Bearer`/`Basic`; maskuj tylko wartość. Jeśli wartość jest już placeholderem (`/^\[[^\]]+-\d+\]$/`), zwróć dopasowanie bez zmian.
- Sekrety:
  ```js
  const SECRET_PEM_RE = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;
  const SECRET_COOKIE_RE = /(["']?\b(?:cookie|set-cookie)\b["']?\s*[:=]\s*)([^\n]+)/gi;
  const SECRET_KV_RE = /(["']?\b(?:password|passwd|pwd|passphrase|secret|client[_-]?secret|private[_-]?key|credentials?|session(?:id)?|csrf|xsrf)\b["']?\s*[:=]\s*)(?:"([^"\n]*)"|'([^'\n]*)'|([^\s,;&}\]]+))/gi;
  ```
  `SECRET_COOKIE_RE` maskuje całą resztę wartości cookie do końca linii (bezpieczniej). `SECRET_KV_RE` zachowuje cudzysłowy i prefiks, maskuje wartość; placeholderów nie maskuje ponownie.
- Użyj `tokenFor('tokens', value)` i `tokenFor('secrets', value)`, żeby powtórzone wartości miały ten sam numer.
- Kolejność: `TOKEN_KV_RE`, `BEARER_RE`, `BASIC_RE`, `JWT_RE`, `KNOWN_TOKEN_RES`, potem `SECRET_PEM_RE`, `SECRET_COOKIE_RE`, `SECRET_KV_RE`. Dzięki temu `Authorization: Bearer ...` jest tokenem, a `password=...` sekretem.

- [ ] **Step 4: Uruchom testy, żeby sprawdzić, że przechodzą**

Run: `node tests/run.js`
Expected: wszystkie testy PASS.

- [ ] **Step 5: Commit**

```bash
git -c safe.directory=F:/TGZ add mask.js tests/mask.test.js
git -c safe.directory=F:/TGZ -c user.name="OpenCode" -c user.email="opencode@localhost" commit -m "feat: mask passwords, tokens and authorization headers"
```

---

### Task 3: E-maile i opcjonalne adresy IP

**Files:**
- Modify: `mask.js`
- Modify: `tests/mask.test.js`

**Interfaces:**
- Consumes: `createMasker`, `MASKING_DEFAULTS` z Task 1-2.
- Produces: działające kategorie `emails` i `ips`; domyślnie `ips` wyłączone.

- [ ] **Step 1: Dopisz failing testy e-maili i IP**

Dopisz do `tests/mask.test.js`:

```js
test('mask: emails are numbered consistently and case-insensitively', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  assertEqual(masker.mask('Kontakt anna@example.com'), 'Kontakt [E-MAIL-1]');
  assertEqual(masker.mask('anna@example.com i bob@example.com'), '[E-MAIL-1] i [E-MAIL-2]');
  assertEqual(masker.mask('ANNA@EXAMPLE.COM'), '[E-MAIL-1]');
  assertEqual(createMasker({ ...MASKING_DEFAULTS, emails: false }).mask('anna@example.com'), 'anna@example.com');
});

test('mask: IPs are off by default and validate IPv4/IPv6 when enabled', () => {
  assertEqual(createMasker(MASKING_DEFAULTS).mask('from 10.0.0.5'), 'from 10.0.0.5');
  const masker = createMasker({ ...MASKING_DEFAULTS, ips: true });
  assertEqual(masker.mask('from 10.0.0.5'), 'from [IP-1]');
  assertEqual(masker.mask('from 10.0.0.5 and 10.0.0.6'), 'from [IP-1] and [IP-2]');
  assertEqual(masker.mask('version 999.1.2.3 date 2026.12.06 time 12:34:56'), 'version 999.1.2.3 date 2026.12.06 time 12:34:56');
  const ipv6 = createMasker({ ...MASKING_DEFAULTS, ips: true });
  assertEqual(ipv6.mask('host fe80::1 and 2001:db8::1'), 'host [IP-1] and [IP-2]');
  assertEqual(ipv6.mask('full 2001:0db8:0000:0000:0000:0000:0000:0001'), 'full [IP-3]');
});

test('mask: custom patterns take precedence over built-in categories', () => {
  const masker = createMasker({
    ...MASKING_DEFAULTS,
    customPatterns: [{ pattern: 'anna@example\\.com', label: 'KONTAKT' }],
  });
  assertEqual(masker.mask('anna@example.com'), '[KONTAKT-1]');
});

test('mask: default categories hide secrets and emails but leave IPs visible', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  assertEqual(
    masker.mask('password=hunter2 for anna@example.com from 10.0.0.5'),
    'password=[HASŁO-1] for [E-MAIL-1] from 10.0.0.5',
  );
});
```

- [ ] **Step 2: Uruchom testy, żeby zobaczyć porażkę**

Run: `node tests/run.js`
Expected: FAIL na nowych testach `mask: emails ...` i `mask: IPs ...`.

- [ ] **Step 3: Zaimplementuj e-maile i IP**

W `mask.js`:
- E-mail: `/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g`; mapa numerów po `value.toLowerCase()`, żeby `ANNA@EXAMPLE.COM` dostało ten sam token co `anna@example.com`.
- IPv4: `/\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g`.
- IPv6: znajdź kandydatów `/[0-9A-Fa-f:]{2,}/g`, a następnie waliduj funkcją:
  - musi zawierać co najmniej dwa dwukropki;
  - jeśli zawiera `::`, to tylko jedno `::`, lewa i prawa strona mogą być puste, każda grupa 1-4 znaki hex, łącznie maks. 8 grup;
  - bez `::` musi mieć dokładnie 8 grup po 1-4 znaki hex;
  - odrzucaj `12:34:56` (3 grupy bez `::`).
- Maskuj IPv4 i poprawne IPv6 przez `tokenFor('ips', value)`.
- Kolejność: e-maile przed IP. `ips` działa tylko, gdy `settings.ips === true`.

- [ ] **Step 4: Uruchom testy, żeby sprawdzić, że przechodzą**

Run: `node tests/run.js`
Expected: wszystkie testy PASS.

- [ ] **Step 5: Commit**

```bash
git -c safe.directory=F:/TGZ add mask.js tests/mask.test.js
git -c safe.directory=F:/TGZ -c user.name="OpenCode" -c user.email="opencode@localhost" commit -m "feat: mask emails and optional IP addresses"
```

---

### Task 4: Maskowanie w zapytaniach AI

**Files:**
- Modify: `ai.js`
- Modify: `tests/ai.test.js`

**Interfaces:**
- Consumes: `createMasker`, `MASKING_DEFAULTS` z `mask.js` (tylko w testach; `ai.js` pozostaje niezależny).
- Produces: `buildAIMessages(event, explanation, lang = 'pl', maskText = identity)`, `buildSummaryMessages(groups, lang = 'pl', maskText = identity)`.
- Produces: `explainWithAI` i `summarizeWithAI` przekazują `config.maskText` do builderów.

- [ ] **Step 1: Dopisz failing testy maskowania promptów**

W `tests/ai.test.js` dodaj import:

```js
const { createMasker, MASKING_DEFAULTS } = require('../mask.js');
```

Dopisz testy:

```js
test('ai: maskText hides secrets and emails in a single-event prompt', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  const ev = makeEvent({ raw: 'password=hunter2 from anna@example.com' });
  const explanation = {
    headline: 'Kontakt anna@example.com',
    detail: '',
    confidence: 'certain',
    severity: 'info',
    facts: [{ label: 'E-mail', value: 'anna@example.com' }],
  };
  const text = buildAIMessages(ev, explanation, 'pl', masker.mask).map((m) => m.content).join('\n');
  assertTrue(!text.includes('hunter2'));
  assertTrue(!text.includes('anna@example.com'));
  assertMatch(text, /\[HASŁO-1\]/);
  assertMatch(text, /\[E-MAIL-1\]/);
});

test('ai: summary masks the raw line before truncating it', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  const raw = `password=hunter2 ${'x'.repeat(278)}anna@example.com`;
  const groups = [{ headline: 'Login anna@example.com', host: '10.0.0.5', items: [makeEvent({ raw })] }];
  const text = buildSummaryMessages(groups, 'pl', masker.mask).map((m) => m.content).join('\n');
  assertTrue(!text.includes('hunter2'));
  assertTrue(!text.includes('anna@'));
  assertMatch(text, /\[HASŁO-1\]/);
});

test('ai: explainWithAI and summarizeWithAI pass config.maskText', async () => {
  const masker = createMasker(MASKING_DEFAULTS);
  let captured = null;
  const fakeFetch = async (url, options) => {
    captured = JSON.parse(options.body);
    return { ok: true, status: 200, json: async () => ({ choices: [{ message: { content: 'OK' } }] }) };
  };
  const ev = makeEvent({ raw: 'password=hunter2' });
  await explainWithAI(ev, { headline: 'x', detail: '', confidence: 'certain', severity: 'info', facts: [] }, {
    endpoint: 'http://x/v1', model: 'm', maskText: masker.mask,
  }, fakeFetch);
  assertTrue(!JSON.stringify(captured).includes('hunter2'));
  assertMatch(JSON.stringify(captured), /\[HASŁO-1\]/);

  await summarizeWithAI([{ headline: 'H', host: 'A', items: [makeEvent({ raw: 'password=hunter2' })] }], {
    endpoint: 'http://x/v1', model: 'm', maskText: masker.mask,
  }, fakeFetch);
  assertTrue(!JSON.stringify(captured).includes('hunter2'));
});
```

- [ ] **Step 2: Uruchom testy, żeby zobaczyć porażkę**

Run: `node tests/run.js`
Expected: FAIL, bo `buildAIMessages` ignoruje czwarty argument i `config.maskText`.

- [ ] **Step 3: Zaimplementuj `maskText` w `ai.js`**

- W `buildAIMessages(event, explanation, lang = 'pl', maskText = (text) => text)`:
  - `const mask = typeof maskText === 'function' ? maskText : (text) => text;`
  - maskuj `event.raw`, `explanation.headline` i każdą wartość `explanation.facts` (etykiety zostają).
- W `buildSummaryMessages(groups, lang = 'pl', maskText = (text) => text)`:
  - maskuj `group.headline`, `group.host ?? '?'`;
  - najpierw maskuj cały `String(group.items[0].raw)`, potem podziel na pierwszą linię i przytnij do 300 znaków.
- W `explainWithAI` i `summarizeWithAI` przekaż `config.maskText` jako odpowiednio czwarty/trzeci argument.
- Nie zmieniaj domyślnego zachowania bez `maskText` (identity).

- [ ] **Step 4: Uruchom testy, żeby sprawdzić, że przechodzą**

Run: `node tests/run.js`
Expected: wszystkie testy PASS, w tym dotychczasowe testy AI.

- [ ] **Step 5: Commit**

```bash
git -c safe.directory=F:/TGZ add ai.js tests/ai.test.js
git -c safe.directory=F:/TGZ -c user.name="OpenCode" -c user.email="opencode@localhost" commit -m "feat: mask sensitive data in AI prompts"
```

---

### Task 5: Maskowanie w raporcie Markdown

**Files:**
- Modify: `app.js`
- Modify: `tests/app.test.js`

**Interfaces:**
- Consumes: `createMasker`, `MASKING_DEFAULTS` z `mask.js` (tylko w testach).
- Produces: `buildMarkdownReport(groups, explain, options = {})`, gdzie `options.maskText?: (text: string) => string`, `options.masked?: boolean`.
- Bez opcji wynik ma być identyczny jak dotychczas.

- [ ] **Step 1: Dopisz failing test maskowanego raportu**

W `tests/app.test.js` dodaj import:

```js
const { createMasker, MASKING_DEFAULTS } = require('../mask.js');
```

Dopisz test:

```js
test('markdown report masks headline, host, detail and raw line on request', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  const groups = [{
    key: 'k1',
    headline: 'Login anna@example.com',
    severity: 'critical',
    host: 'anna@example.com',
    items: [makeEvent({ raw: 'password=hunter2 from anna@example.com' })],
  }];
  const explain = () => ({
    headline: 'x',
    detail: 'Kontakt anna@example.com',
    confidence: 'certain',
    severity: 'critical',
    facts: [],
  });
  const md = buildMarkdownReport(groups, explain, { maskText: masker.mask, masked: true });
  assertTrue(!md.includes('hunter2'));
  assertTrue(!md.includes('anna@example.com'));
  assertMatch(md, /\[HASŁO-1\]/);
  assertMatch(md, /\[E-MAIL-1\]/);
  assertMatch(md, /Dane wrażliwe: zamaskowane/);
});
```

- [ ] **Step 2: Uruchom testy, żeby zobaczyć porażkę**

Run: `node tests/run.js`
Expected: FAIL, bo raport nie maskuje i nie ma noty.

- [ ] **Step 3: Zaimplementuj opcje w `buildMarkdownReport`**

- Sygnatura: `function buildMarkdownReport(groups, explain, options = {})`.
- `const maskText = typeof options.maskText === 'function' ? options.maskText : (text) => text;`
- Jeśli `options.masked === true`, po linii `Wygenerowano: ...` dodaj `Dane wrażliwe: zamaskowane (placeholdery, np. [IP-1]).`
- Maskuj: `group.headline` w nagłówku `###`, `group.host` (jeśli nie null), `explanation.detail` i pierwszą linię `group.items[0].raw` po pełnym zamaskowaniu i przed `slice(0, 500)`.
- Nie zmieniaj istniejącego testu `buildMarkdownReport(groups, explain)`.

- [ ] **Step 4: Uruchom testy, żeby sprawdzić, że przechodzą**

Run: `node tests/run.js`
Expected: wszystkie testy PASS.

- [ ] **Step 5: Commit**

```bash
git -c safe.directory=F:/TGZ add app.js tests/app.test.js
git -c safe.directory=F:/TGZ -c user.name="OpenCode" -c user.email="opencode@localhost" commit -m "feat: mask sensitive data in markdown reports"
```

---

### Task 6: Panel ustawień maskowania i trwałość

**Files:**
- Modify: `index.html`
- Modify: `styles.css`
- Modify: `app.js`
- Modify: `tests/app.test.js`

**Interfaces:**
- Consumes: `maskApi` (require/global z `mask.js`), `MASKING_DEFAULTS`, `sanitizeMaskingSettings`, `maskingSettingsKey`, `isValidMaskingPattern`, `createMasker`.
- Produces: `maskingSummaryText(settings) -> string` (eksportowane do testów).
- Produces: `loadMaskingSettings()`, `saveMaskingSettings(settings)`, `renderMaskingPanel()`, `initMaskingPanel()`, `commitMaskingSettings(next, message)`.
- Produces: globalne `maskingSettings`, `masker`, `currentMasker()`, `resetMasker()`.

- [ ] **Step 1: Dopisz failing test podsumowania panelu**

W `tests/app.test.js` dodaj `maskingSummaryText` do importu z `../app.js` i test:

```js
test('masking panel summary describes active categories', () => {
  assertEqual(
    maskingSummaryText({ ...MASKING_DEFAULTS }),
    'Maskowanie danych wrażliwych (włączone: hasła, tokeny, e-maile)',
  );
  assertEqual(
    maskingSummaryText({ ...MASKING_DEFAULTS, enabled: false }),
    'Maskowanie danych wrażliwych (wyłączone)',
  );
  assertEqual(
    maskingSummaryText({
      ...MASKING_DEFAULTS,
      ips: true,
      customPatterns: [{ pattern: 'x', label: 'X' }],
    }),
    'Maskowanie danych wrażliwych (włączone: hasła, tokeny, e-maile, adresy IP, 1 wzorzec)',
  );
});
```

- [ ] **Step 2: Uruchom testy, żeby zobaczyć porażkę**

Run: `node tests/run.js`
Expected: FAIL, bo `maskingSummaryText` nie istnieje.

- [ ] **Step 3: Dodaj panel do `index.html`**

Po sekcji `.input-section`, a przed `#ai-settings`, wstaw:

```html
<details id="masking-settings">
  <summary id="masking-summary">Maskowanie danych wrażliwych</summary>
  <div class="masking-grid">
    <label class="ai-toggle"><input type="checkbox" id="masking-enabled"> ukrywaj dane wrażliwe w kartach, eksporcie i AI</label>
    <label><input type="checkbox" id="masking-secrets"> hasła i sekretne pola</label>
    <label><input type="checkbox" id="masking-tokens"> tokeny i klucze</label>
    <label><input type="checkbox" id="masking-emails"> e-maile</label>
    <label><input type="checkbox" id="masking-ips"> adresy IP</label>
  </div>
  <p class="masking-hint">Wyszukiwarka nadal działa na oryginalnym logu - możesz szukać po ukrytym IP lub e-mailu. Placeholdery są numerowane, np. [IP-1], więc widać powtórzenia tej samej wartości.</p>
  <div class="masking-patterns">
    <h4>Własne wzorce</h4>
    <div id="masking-patterns-list" class="custom-rules-list"></div>
    <div class="masking-pattern-form">
      <input type="text" id="masking-pattern" placeholder="Wzorzec (regex), np. \b\d{16}\b" spellcheck="false">
      <input type="text" id="masking-label" placeholder="Etykieta, np. KARTA" maxlength="24">
      <button id="masking-add-pattern" type="button">Dodaj wzorzec</button>
      <span id="masking-status" class="rules-status"></span>
    </div>
  </div>
  <p class="ai-privacy">Maskowanie jest filtrem best-effort - przed udostępnieniem raportu sprawdź, czy nic wrażliwego nie zostało. Ustawienia zapisują się w tej przeglądarce; treść logów nie.</p>
</details>
```

Dodaj `<script src="mask.js"></script>` przed `<script src="app.js"></script>` (najlepiej po `rules.js`).

W panelu reguł dodaj ukrytą uwagę:

```html
<p id="rules-mask-note" class="rules-hint" hidden>Przy włączonym maskowaniu reguła i tak zapisze oryginalny fragment linii (lokalnie) - nie twórz reguł z linii zawierających sekrety.</p>
```

- [ ] **Step 4: Dodaj style panelu**

W `styles.css`:
- Rozszerz selektory `#ai-settings` o `#masking-settings` (tło, padding, border, radius, summary).
- Dodaj `.masking-grid` analogiczny do `.ai-settings-grid` oraz `.masking-pattern-form` (flex, wrap, gap, margin).
- Ostyluj `#masking-pattern`, `#masking-label`, `#masking-add-pattern` spójnie z polami AI.
- W `@media print` dodaj `#masking-settings` do listy ukrywanych sekcji.

- [ ] **Step 5: Zaimplementuj logikę panelu w `app.js`**

Na górze `app.js` dodaj `maskApi`:

```js
const maskApi = (typeof module !== 'undefined' && module.exports)
  ? require('./mask.js')
  : {
      MASKING_DEFAULTS,
      MASKING_SETTINGS_KEY,
      sanitizeMaskingSettings,
      maskingSettingsKey,
      isValidMaskingPattern,
      createMasker,
    };
```

Następnie:
- `maskingSummaryText(settings)`:
  - wyłączone → `Maskowanie danych wrażliwych (wyłączone)`;
  - włączone → kategorie w kolejności: `hasła`, `tokeny`, `e-maile`, `adresy IP`, potem `N wzorzec/wzorce/wzorców` przez `pluralPL`;
  - brak kategorii → `Maskowanie danych wrażliwych (włączone, brak kategorii)`.
- `loadMaskingSettings()` czyta `localStorage[maskApi.MASKING_SETTINGS_KEY]`, parsuje JSON i sanitizuje; błąd → `maskApi.sanitizeMaskingSettings(null)`.
- `saveMaskingSettings(settings)` zapisuje JSON w `try/catch`.
- `let maskingSettings = null; let masker = null;`
- `currentMasker()`:
  ```js
  const key = `${maskApi.maskingSettingsKey(maskingSettings)}|${uiLang}`;
  if (!masker || masker.key !== key) masker = maskApi.createMasker(maskingSettings, uiLang);
  return masker;
  ```
- `resetMasker()` ustawia `masker = null`.
- `renderMaskingPanel()`:
  - ustawia checkboxy z `maskingSettings`;
  - gdy master off, kategorie i pola własnych wzorców są `disabled`;
  - ustawia `#masking-summary.textContent = maskingSummaryText(maskingSettings)`;
  - buduje listę wzorców: etykieta lub `WŁASNE`, `: pattern`, przycisk `×` usuwający;
  - ustawia `#rules-mask-note.hidden = !maskingSettings.enabled`.
- `commitMaskingSettings(next, message)`:
  - `maskingSettings = maskApi.sanitizeMaskingSettings(next);`
  - `saveMaskingSettings(maskingSettings); resetMasker(); invalidateAIResults(); renderMaskingPanel(); refresh();`
  - jeśli `message`, ustaw `#masking-status` po renderze.
- `initMaskingPanel()`:
  - `maskingSettings = loadMaskingSettings();`
  - listenery: master, cztery kategorie, `#masking-add-pattern`;
  - dodawanie wzorca: walidacja `isValidMaskingPattern`, duplikat, limit 20, komunikat błędu; sukces → `commitMaskingSettings(..., 'Dodano wzorzec.')` i wyczyszczenie pól;
  - usuwanie wzorca przez `commitMaskingSettings(..., 'Usunięto wzorzec.')`.
- W `init()` wywołaj `initMaskingPanel();` przed `refresh();`.
- Wyeksportuj `maskingSummaryText` w guardzie Node.

- [ ] **Step 6: Uruchom testy**

Run: `node tests/run.js`
Expected: wszystkie testy PASS, w tym `masking panel summary ...`.

- [ ] **Step 7: Sprawdź panel w przeglądarce**

Otwórz `index.html`, sprawdź:
- domyślnie zaznaczone: master, hasła, tokeny, e-maile; IP odznaczone;
- przełącz master off → kategorie i dodawanie wzorców nieaktywne, podsumowanie „(wyłączone)”;
- dodaj wzorzec `\bK-\d+\b` z etykietą `KARTA` → pojawia się na liście, znika po `×`;
- niepoprawny regex `[` → czytelny komunikat, brak zapisu;
- po odświeżeniu strony ustawienia i wzorce wracają;
- brak błędów w konsoli.

- [ ] **Step 8: Commit**

```bash
git -c safe.directory=F:/TGZ add index.html styles.css app.js tests/app.test.js
git -c safe.directory=F:/TGZ -c user.name="OpenCode" -c user.email="opencode@localhost" commit -m "feat: add sensitive data masking settings panel"
```

---

### Task 7: Maskowanie kart, incydentów, wykresów, nierozpoznanych i eksportu

**Files:**
- Modify: `app.js`
- Modify: `index.html` (jeśli nota reguł nie została dodana w Task 6)

**Interfaces:**
- Consumes: `currentMasker()`, `masker.key`, `buildMarkdownReport(..., { maskText, masked })`.
- Produces: wszystkie widoczne teksty logów przechodzą przez `masker.mask`; cache widoku odświeża się przy zmianie `masker.key`.

- [ ] **Step 1: Podłącz masker do kart i incydentów**

W `app.js`:
- `renderGroupCard(group)`:
  - pobierz `const masker = currentMasker();` i lokalną funkcję `mask(value)`;
  - maskuj `group.headline`, `explanation.detail`, wartości `explanation.facts`, każdą surową linię w `details` i wartości `first.extra`;
  - zapamiętaną odpowiedź AI wyświetlaj jako `masker.mask(stored)`.
- `renderIncidents(incidents)`: maskuj `inc.headline` i `inc.detail`.
- `renderStats(analysis)`: etykietę hosta w `host-name` przepuść przez `currentMasker().mask`.
- `renderChips(analysis)`:
  - `const masker = currentMasker();`
  - klucz `chipsKey` ma zawierać `masker.key`;
  - etykieta chipa hosta = `masker.mask(host)`, ale `filterState.hosts` i `toggleIn` nadal używają oryginalnego `host`.
- `appendUnparsedBatch(lines, rules)`: wyświetlaj `currentMasker().mask(line)`; zapis reguły nadal używa oryginalnego `line`.
- `renderUnparsedSection(lines, rules)`: `unparsedState` ma zawierać `maskingKey`; reset listy, gdy zmieni się `lines`, `rules` lub `maskingKey`.
- `fillPrintReport()`: maskuj nagłówek `h3`, `explanation.detail` i wartości faktów.
- `exportMarkdown()`: wywołaj `buildMarkdownReport(visibleGroups, explainEvent, { maskText: currentMasker().mask, masked: currentMasker().enabled })`.

- [ ] **Step 2: Podłącz klucz maskowania do cache i resetów**

W `app.js`:
- Zmień `lastStatsLang` na `lastStatsKey` (albo trzymaj równoważny klucz `uiLang|masker.key`).
- Dodaj `lastRenderedMaskingKey`.
- W `refresh()`:
  - `const maskKey = currentMasker().key;`
  - przerenderuj incydenty, nierozpoznane i statystyki, gdy zmieni się `analysis` **lub** `maskKey`;
  - `renderChips` wołaj zawsze, ale jego cache ma zawierać `maskKey`.
- W `translateInput()`, gdy `text !== lastTranslatedText`: po `invalidateAIResults()` wywołaj `resetMasker()`.
- W obsłudze `#clear-btn`: po `invalidateAIResults()` wywołaj `resetMasker()`.
- Przy zmianie języka (`#lang-select`) nie musisz jawnie resetować maskera, bo `currentMasker()` wykryje zmianę `uiLang` przez `key`; upewnij się, że widok się przerysowuje (już wywołuje `refresh()`).

- [ ] **Step 3: Sprawdź zachowanie w przeglądarce**

Otwórz `index.html` i wklej log zawierający:
- Wazuh JSON z `data.srcip`, `agent.ip`, `full_log` z `password=hunter2` i `anna@example.com`;
- linię nierozpoznaną z e-mailem/hasłem;
- 6 nieudanych logowań z tego samego IP, żeby pojawił się incydent brute force.

Sprawdź:
- domyślnie hasła i e-maile są ukryte w karcie, faktach, szczegółach, incydencie i nierozpoznanej linii; IP widoczne;
- po włączeniu „adresy IP” IP w faktach, incydencie, szczegółach i etykietach chipów/wykresu zmienia się na `[IP-1]` (ta sama wartość = ten sam numer);
- wyszukiwarka `ip:10.0.0.5` nadal znajduje zdarzenie, choć wynik pokazuje `[IP-1]`;
- po zmianie filtra/sortowania numeracja się nie zmienia;
- `fillPrintReport()` i `buildMarkdownReport(...)` (z maskerem) nie zawierają oryginalnych sekretów/e-maili;
- przełączenie PL/EN zmienia etykiety placeholderów na `[HASŁO-1]`/`[PASSWORD-1]` i przerysowuje widok;
- brak błędów w konsoli.

- [ ] **Step 4: Uruchom testy**

Run: `node tests/run.js`
Expected: wszystkie testy PASS.

- [ ] **Step 5: Commit**

```bash
git -c safe.directory=F:/TGZ add app.js index.html
git -c safe.directory=F:/TGZ -c user.name="OpenCode" -c user.email="opencode@localhost" commit -m "feat: mask sensitive data in cards, exports and unparsed lines"
```

---

### Task 8: Maskowanie w AI po stronie aplikacji

**Files:**
- Modify: `app.js`
- Modify: `index.html` (tekst prywatności AI)

**Interfaces:**
- Consumes: `currentMasker().mask`, `masker.key`, `aiConfigFromForm()`, `buildAIMessages`/`buildSummaryMessages` z Task 4.
- Produces: `aiConfigFromForm()` zwraca `maskText`; `aiAnswerKey` zawiera klucz maskera; odpowiedzi AI są wyświetlane po maskowaniu.

- [ ] **Step 1: Podłącz masker do konfiguracji AI**

W `app.js`:
- `aiConfigFromForm()` dodaj `maskText: currentMasker().mask`.
- `aiAnswerKey(event)` zmień na `${uiLang}\n${currentMasker().key}\n${event.raw}`.
- `createAIButton(...)`:
  - odpowiedź AI przechowuj w `aiAnswers` bez zmian (surowo), ale przy wyświetlaniu w `renderGroupCard` maskuj ją `currentMasker().mask(stored)` (już w Task 7);
  - po otrzymaniu odpowiedzi nie dodawaj jej bezpośrednio bez maskowania - użyj `currentMasker().mask(answer)` przy tworzeniu elementu `p.ai-explanation`.
- `initAISummary()`:
  - w `window.confirm` dodaj informację zależną od `currentMasker().enabled`: „Dane wrażliwe są maskowane przed wysłaniem.” albo „Dane nie są maskowane.”;
  - wynik summary ustaw jako `currentMasker().mask(answer)` (z zachowaniem guardu `requestId`).
- W `index.html` zaktualizuj `.ai-privacy` przy ustawieniach AI: „Gdy maskowanie jest włączone, do modelu trafiają placeholdery zamiast haseł, tokenów i e-maili.”

- [ ] **Step 2: Sprawdź AI w przeglądarce z mockiem `fetch`**

W konsoli przeglądarki:
- ustaw `window.fetch` na funkcję, która zapisuje `JSON.parse(options.body)` do `window.__aiBody` i zwraca odpowiedź OpenAI z tekstem zawierającym `anna@example.com`;
- włącz AI, ustaw endpoint/model, wczytaj log z `password=hunter2` i `anna@example.com`;
- kliknij „Wyjaśnij przez AI”:
  - `window.__aiBody` nie zawiera `hunter2` ani `anna@example.com`, zawiera `[HASŁO-1]`/`[E-MAIL-1]`;
  - wyświetlona odpowiedź ma zamaskowany e-mail;
- kliknij „Podsumuj całość przez AI” z `window.confirm = () => true`:
  - body podsumowania nie zawiera sekretów/e-maili;
  - wyświetlony wynik jest zamaskowany;
- zmiana ustawień maskowania czyści zapamiętane odpowiedzi AI i podsumowanie;
- brak błędów konsoli.

- [ ] **Step 3: Uruchom testy**

Run: `node tests/run.js`
Expected: wszystkie testy PASS.

- [ ] **Step 4: Commit**

```bash
git -c safe.directory=F:/TGZ add app.js index.html
git -c safe.directory=F:/TGZ -c user.name="OpenCode" -c user.email="opencode@localhost" commit -m "feat: apply masking to AI requests and answers"
```

---

### Task 9: README, weryfikacja końcowa i commit dokumentacji

**Files:**
- Modify: `README.md`

**Interfaces:**
- Consumes: całość z Task 1-8.
- Produces: opis funkcji i ograniczeń dla użytkownika.

- [ ] **Step 1: Zaktualizuj README**

Dodaj sekcję `## Maskowanie danych wrażliwych` (najlepiej po „Duże pliki i wydajność”):
- domyślnie włączone hasła, tokeny i e-maile; IP opcjonalnie;
- placeholdery numerowane (`[HASŁO-1]`, `[E-MAIL-1]`, `[IP-1]`) i stałe w obrębie logu;
- maskowanie w kartach, incydentach, nierozpoznanych liniach, wykresach/chipach, eksporcie MD/PDF i AI;
- wyszukiwarka nadal działa na oryginalnym logu;
- własne wzorce regex + etykieta, walidacja, limit 20;
- ustawienia w `localStorage` (`maskingSettings`), logi nigdy nie są zapisywane;
- filtr best-effort - sprawdź raport przed udostępnieniem;
- uwaga: własne reguły wyjaśnień zapisują oryginalny fragment linii i są eksportowane jawnie.

Zaktualizuj też:
- sekcję AI: maskowanie przed wysłaniem, jeśli włączone;
- listę zapisywanych danych: motyw, reguły, ustawienia maskowania;
- strukturę plików: dodaj `mask.js`;
- „Jak używać”: krótka wzmianka o panelu maskowania.

- [ ] **Step 2: Uruchom pełne testy**

Run: `node tests/run.js`
Expected: wszystkie testy PASS (dotychczasowe 102 + nowe), 0 failed.

- [ ] **Step 3: Wykonaj końcowy smoke w przeglądarce**

Otwórz `index.html` i sprawdź:
- domyślne ustawienia i trwałość po odświeżeniu;
- maskowanie w kartach, incydentach, nierozpoznanych, chipach/wykresach, eksporcie i wydruku;
- wyszukiwanie po oryginalnym IP/e-mailu;
- własny wzorzec i jego usunięcie;
- AI z mockiem `fetch` (payload i odpowiedź);
- brak błędów w konsoli (`level: 'error'`).

- [ ] **Step 4: Sprawdź wydajność na dużym logu**

Wczytaj 100 tys. linii (np. GELF/Wazuh) z włączonym maskowaniem:
- parsowanie i pierwsze karty powinny pozostać w dotychczasowych widełkach (ok. 0,05-0,4 s parsowania, bez wielosekundowego zawieszenia);
- wyszukiwanie i sortowanie nie mogą zwolnić bardziej niż dotychczas (maskowanie nie dotyczy wyszukiwarki);
- eksport Markdown może być wolniejszy - zanotuj czas; jeśli przekracza kilka sekund, dopisz do README ostrzeżenie o dużych eksportach.

- [ ] **Step 5: Commit**

```bash
git -c safe.directory=F:/TGZ add README.md
git -c safe.directory=F:/TGZ -c user.name="OpenCode" -c user.email="opencode@localhost" commit -m "docs: describe sensitive data masking"
```

- [ ] **Step 6: Sprawdź stan gałęzi**

Run:
```bash
git -c safe.directory=F:/TGZ status --short --branch
git -c safe.directory=F:/TGZ log --oneline -5
```
Expected: czyste drzewo, gałąź `feature/sensitive-data-masking`, commity z Task 1-9.

---

## Self-Review

- **Spec coverage:** defaults and settings (Task 1, 6), secrets/tokens (Task 2), emails/IP (Task 3), AI prompts (Task 4, 8), Markdown (Task 5), UI/persistence (Task 6), rendered output/cache (Task 7), README/final verification (Task 9). Search-on-raw and rules note are covered by Task 7 and Task 6.
- **Type consistency:** `createMasker(settings, lang) -> {enabled, key, mask}` is used consistently; `buildAIMessages(..., maskText)` and `buildSummaryMessages(..., maskText)` match the tests; `buildMarkdownReport(..., { maskText, masked })` matches app wiring.
- **Review Focus tests:** quoted secret (Task 2), IP-like dates/times/versions (Task 3), numbering consistency (Task 1/2/3/5), search on original (Task 7 browser), summary truncation (Task 4), invalid regex (Task 1/6).
- **Proportion:** the plan names exact interfaces, tests and UI ids; implementation bodies remain for the executor.
