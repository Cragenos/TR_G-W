# Translator logów Graylog / Wazuh - plan implementacji

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Lokalna aplikacja webowa na Windows, która zamienia surowe logi z Grayloga i Wazuch na czytelne po polsku wyjaśnienia "co się dzieje", z opcjonalnym wsparciem AI.

**Architecture:** Jednostronicowa aplikacja w czystym HTML/CSS/JS (skrypty klasyczne, bez build-stepu), działająca z `file://`. Parser normalizuje każdą linię do wspólnego modelu `LogEvent`, silnik reguł (`rules.js` + `explain.js`) składa polskie wyjaśnienia, a `ai.js` opcjonalnie dopytuje model tylko o pojedynczą linię. Logika czysta jest testowana w Node (`node tests/run.js`), UI weryfikowane ręcznie w przeglądarce.

**Tech Stack:** HTML, CSS, JavaScript (ES2020, skrypty klasyczne), Node.js wyłącznie jako runner testów. Zero zależności.

**Spec:** `docs/superpowers/specs/2026-12-06-log-translator-design.md`

## Global Constraints

- Zero zależności runtime i zero build-stepu: tylko pliki HTML/CSS/JS; aplikacja otwiera się podwójnym klikiem (`file://`) na Windows.
- Skrypty klasyczne (nie ES modules - moduły są blokowane na `file://`). Każdy plik JS kończy się guardem `if (typeof module !== 'undefined' && module.exports) { module.exports = {...}; }`, żeby te same pliki działały w przeglądarce i w Node.
- Wszystkie wyjaśnienia i UI po polsku, prostym językiem, dla osoby nietechnicznej. Identyfikatory w kodzie po angielsku.
- AI domyślnie WYŁĄCZONE. Do modelu trafia tylko pojedyncza linia logu. Klucz API wyłącznie w pamięci karty przeglądarki (bez localStorage). Domyślny endpoint: `http://localhost:11434/v1`.
- Jedna linia logu = jedno zdarzenie (jedna karta). Licznik powtórzeń tylko z pola `firedtimes` w logu.
- Mapowanie wagi Wazuh (0-15): 0-3 `info`, 4-7 `notice`, 8-11 `warning`, 12-15 `critical`. Syslog/GELF (0-7): 0-2 `critical`, 3-4 `warning`, 5 `notice`, 6-7 `info`.
- Wspólny model zdarzenia `LogEvent` (typedef JSDoc w `parser.js`) - wszystkie moduły komunikują się wyłącznie nim.
- Testy: `node tests/run.js` musi przechodzić w całości. Żaden test nie może zależeć od bibliotek zewnętrznych.
- Obsługiwane wejścia: Wazuh alert JSON, GELF, RFC3164, log serwera Graylog, surowe linie; inne warianty degradacyjnie do trybu "fakty + surowa linia".

## Review Focus

1. Wielolinijkowy JSON wklejony z konsoli (pretty-printed Wazuh/GELF) - musi się poskładać w jedno zdarzenie, nie rozsypać na śmieci.
2. Jedna uszkodzona linia w środku pliku - reszta musi się sparsować, zła linia trafia do `unparsed` widocznego w UI.
3. Bardzo duże wejście (10k+ linii) - przeglądarka nie może zamarznąć; renderowane tylko porcje z przyciskiem "Pokaż więcej".
4. Polskie znaki w logach (UTF-8, np. polskie komunikaty Windows) - poprawne od wejścia po kartę wyniku.
5. AI w złym stanie: brak internetu / zły endpoint / pusty model - czytelny komunikat błędu, aplikacja nie pada; AI domyślnie wyłączone.

---

### Task 1: Szkielet projektu, repozytorium i harness testowy

**Files:**
- Create: `index.html` (minimalny nagłówek), `styles.css` (pusty bazowy), `tests/assert.js`, `tests/run.js`, `tests/smoke.test.js`
- Repo: `git init` w `F:\TGZ`

**Interfaces:**
- Produces: globalne funkcje harnessu z `tests/assert.js`: `test(name: string, fn: Function)`, `runTests(): Promise<{passed: number, failed: number}>`, `assertEqual(actual, expected, label?)`, `assertDeepEqual(actual, expected, label?)`, `assertTrue(value, label?)`, `assertMatch(text: string, pattern: RegExp, label?)`. Testy są rejestrowane przez `test()` i uruchamiane przez `runTests()` (obsługa async).

- [ ] **Step 1: Zainicjuj repozytorium**

Run: `git init` (w `F:\TGZ`), potem `git status` - oczekiwane: nowe repo, bez commitów.

- [ ] **Step 2: Napisz test dymny (będzie czerwony)**

`tests/smoke.test.js`:

```js
const { test, assertEqual } = require('./assert.js');

test('harness: passing assertion is registered', () => {
  assertEqual(1 + 1, 2);
});
```

- [ ] **Step 3: Uruchom go, żeby zobaczyć błąd**

Run: `node tests/run.js`
Expected: FAIL - `Cannot find module './assert.js'` (harness jeszcze nie istnieje).

- [ ] **Step 4: Napisz harness**

`tests/assert.js` - rejestr testów, asercje rzucające `Error` z czytelnym komunikatem, `async function runTests()` uruchamiający każdy test po kolei (`await fn()`), wypisujący `PASS`/`FAIL` z nazwą testu i podsumowanie `N passed, M failed`; eksport przez `module.exports`.

`tests/run.js`:

```js
const { runTests } = require('./assert.js');
require('./smoke.test.js');

runTests().then(({ failed }) => {
  process.exitCode = failed > 0 ? 1 : 0;
});
```

- [ ] **Step 5: Uruchom testy, żeby zobaczyć zielone**

Run: `node tests/run.js`
Expected: `PASS  harness: passing assertion is registered`, potem `1 passed, 0 failed`.

- [ ] **Step 6: Utwórz minimalny index.html i styles.css**

`index.html`: `<!DOCTYPE html>`, `lang="pl"`, `meta charset="UTF-8"`, tytuł `Translator logów Graylog / Wazuh`, podpięty `styles.css`, nagłówek `<h1>` i pusty `<main>`. `styles.css`: prosty reset + czytelna typografia.

- [ ] **Step 7: Sprawdź ręcznie**

Otwórz `index.html` w przeglądarce - widoczny nagłówek strony.

- [ ] **Step 8: Commit**

```bash
git add -A
git commit -m "chore: project skeleton and test harness"
```

---

### Task 2: Model zdarzenia i parser Wazuh JSON

**Files:**
- Create: `parser.js`, `tests/parser.test.js`
- Modify: `tests/run.js` (dodać `require('./parser.test.js');`)

**Interfaces:**
- Produces:
  - Typ `LogEvent` (JSDoc typedef w `parser.js`):
    `{ time: string|null, host: string|null, source: 'wazuh'|'gelf'|'rsyslog'|'graylog-server'|'plaintext', user: string|null, ip: string|null, process: string|null, rule: { id: string|null, name: string|null, groups: string[], level: number|null, scale: 'wazuh'|'syslog'|null }, severity: 'info'|'notice'|'warning'|'critical', message: string, raw: string, extra: Object<string, any> }`
  - Typ `Severity` = `'info'|'notice'|'warning'|'critical'`
  - `parseWazuhEvent(obj: object, raw: string): LogEvent`
  - `severityFromWazuhLevel(level: number|null): Severity`

- [ ] **Step 1: Napisz testy (czerwone)**

`tests/parser.test.js`:

```js
const { test, assertEqual, assertDeepEqual } = require('./assert.js');
const { parseWazuhEvent, severityFromWazuhLevel } = require('../parser.js');

const WAZUH_ALERT = {
  timestamp: '2026-12-06T21:51:34.907+0000',
  rule: { level: 3, description: 'Software protection service scheduled successfully.', id: '60642', firedtimes: 3, groups: ['windows', 'windows_application'] },
  agent: { id: '001', name: 'win-demo-01', ip: '127.0.0.1' },
  manager: { name: 'wazuh.manager' },
  id: '1796593894.1195142',
  decoder: { name: 'windows_eventchannel' },
  location: 'EventChannel',
};

test('wazuh: basic fields are extracted', () => {
  const ev = parseWazuhEvent(WAZUH_ALERT, JSON.stringify(WAZUH_ALERT));
  assertEqual(ev.source, 'wazuh');
  assertEqual(ev.host, 'win-demo-01');
  assertEqual(ev.rule.id, '60642');
  assertEqual(ev.rule.level, 3);
  assertEqual(ev.rule.scale, 'wazuh');
  assertDeepEqual(ev.rule.groups, ['windows', 'windows_application']);
  assertEqual(ev.time, '2026-12-06T21:51:34.907+00:00');
  assertEqual(ev.severity, 'info');
  assertEqual(ev.extra.firedtimes, 3);
});

test('wazuh: severity mapping follows the agreed scale', () => {
  assertEqual(severityFromWazuhLevel(0), 'info');
  assertEqual(severityFromWazuhLevel(3), 'info');
  assertEqual(severityFromWazuhLevel(4), 'notice');
  assertEqual(severityFromWazuhLevel(7), 'notice');
  assertEqual(severityFromWazuhLevel(8), 'warning');
  assertEqual(severityFromWazuhLevel(11), 'warning');
  assertEqual(severityFromWazuhLevel(12), 'critical');
  assertEqual(severityFromWazuhLevel(15), 'critical');
  assertEqual(severityFromWazuhLevel(null), 'info');
});

test('wazuh: extracts user and ip from data fields', () => {
  const ev = parseWazuhEvent({
    rule: { level: 10, groups: ['authentication_failed'] },
    data: { srcuser: 'root', srcip: '10.0.0.5' },
  }, 'raw');
  assertEqual(ev.user, 'root');
  assertEqual(ev.ip, '10.0.0.5');
  assertEqual(ev.severity, 'warning');
});

test('wazuh: tolerates missing fields', () => {
  const ev = parseWazuhEvent({ timestamp: '2026-12-06T21:51:34.907+0000' }, '{}');
  assertDeepEqual(ev.rule.groups, []);
  assertEqual(ev.rule.level, null);
  assertEqual(ev.severity, 'info');
  assertEqual(ev.message, '');
});
```

- [ ] **Step 2: Uruchom testy, żeby zobaczyć błąd**

Run: `node tests/run.js`
Expected: FAIL - `Cannot find module '../parser.js'`.

- [ ] **Step 3: Zaimplementuj `parser.js`**

Na górze typedef `LogEvent`, niżej `severityFromWazuhLevel` (progi 3/7/11 wg Global Constraints) i `parseWazuhEvent`:
- `time`: `obj.timestamp` z normalizacją offsetu `+0000` → `+00:00` (`raw.replace(/([+-]\d{2})(\d{2})$/, '$1:$2')`), `null` gdy brak,
- `host`: `obj.agent?.name ?? obj.manager?.name ?? null`,
- `user`: `obj.data?.srcuser ?? obj.data?.dstuser ?? null`,
- `ip`: `obj.data?.srcip ?? obj.data?.dstip ?? null`,
- `process`: `obj.decoder?.name ?? null`,
- `rule`: `{ id, name: rule.description, groups: rule.groups ?? [], level: rule.level ?? null, scale: 'wazuh' }`,
- `message`: `obj.full_log ?? obj.rule?.description ?? ''`,
- `extra`: `firedtimes` (gdy liczba) i `location` (gdy jest),
- `raw`: przekazany string.

Guard eksportu na końcu pliku: `parseWazuhEvent`, `severityFromWazuhLevel`.

- [ ] **Step 4: Uruchom testy, żeby zobaczyć zielone**

Run: `node tests/run.js`
Expected: wszystkie `PASS`.

- [ ] **Step 5: Commit**

```bash
git add parser.js tests/parser.test.js tests/run.js
git commit -m "feat: log event model and wazuh json parser"
```

---

### Task 3: Parser GELF, plaintext, detekcja formatu, wielolinijkowy JSON

**Files:**
- Modify: `parser.js`, `tests/parser.test.js`

**Interfaces:**
- Produces:
  - `parseGelfEvent(obj: object, raw: string): LogEvent`
  - `parseRsyslogLine(line: string): LogEvent|null`
  - `parseGraylogServerLine(line: string): LogEvent|null`
  - `parsePlainLine(line: string): LogEvent`
  - `detectFormat(line: string): 'wazuh'|'gelf'|'rsyslog'|'graylog-server'|'plaintext'`
  - `severityFromSyslogLevel(level: number|null): Severity`
  - `parseLogText(text: string): { events: LogEvent[], unparsed: string[] }`
- Consumes: `LogEvent`, `parseWazuhEvent`, `severityFromWazuhLevel` z Task 2.

- [ ] **Step 1: Napisz testy (czerwone)**

Dopisz do `tests/parser.test.js` (rozszerz import o nowe funkcje):

```js
test('gelf: parsed from a JSON line', () => {
  const gelf = { version: '1.1', host: 'web-01', short_message: 'Backup failed', full_message: 'Backup failed with exit code 1', timestamp: 1765000000, level: 3, facility: 'cron' };
  const { events } = parseLogText(JSON.stringify(gelf));
  assertEqual(events.length, 1);
  assertEqual(events[0].source, 'gelf');
  assertEqual(events[0].host, 'web-01');
  assertEqual(events[0].message, 'Backup failed with exit code 1');
  assertEqual(events[0].severity, 'warning');
  assertEqual(events[0].time, '2025-12-06T05:46:40.000Z');
});

test('rsyslog: RFC3164 line', () => {
  const ev = parseRsyslogLine('Dec  6 21:52:49 web-01 sshd[1234]: Failed password for root from 10.0.0.5 port 4242 ssh2');
  assertEqual(ev.source, 'rsyslog');
  assertEqual(ev.host, 'web-01');
  assertEqual(ev.process, 'sshd');
  assertMatch(ev.message, /Failed password/);
});

test('graylog server log: parsed', () => {
  const ev = parseGraylogServerLine('2026-12-06 17:44:43,684 INFO : org.graylog2.periodical.Periodicals - Starting [x] periodical');
  assertEqual(ev.source, 'graylog-server');
  assertEqual(ev.process, 'org.graylog2.periodical.Periodicals');
  assertEqual(ev.severity, 'info');
  assertEqual(ev.message, 'Starting [x] periodical');
});

test('detectFormat distinguishes inputs', () => {
  assertEqual(detectFormat('{"rule":{"level":3},"agent":{"name":"x"}}'), 'wazuh');
  assertEqual(detectFormat('{"version":"1.1","host":"a","short_message":"m"}'), 'gelf');
  assertEqual(detectFormat('Dec  6 21:52:49 web-01 sshd[1234]: msg'), 'rsyslog');
  assertEqual(detectFormat('2026-12-06 17:44:43,684 INFO : org.graylog2.X - msg'), 'graylog-server');
  assertEqual(detectFormat('po prostu linia tekstu'), 'plaintext');
});

test('multi-line pretty-printed JSON is joined into one event', () => {
  const text = '{\n  "rule": {"level": 12, "groups": ["x"]},\n  "agent": {"name": "A"}\n}';
  const { events, unparsed } = parseLogText(text);
  assertEqual(events.length, 1);
  assertEqual(events[0].source, 'wazuh');
  assertEqual(events[0].severity, 'critical');
  assertEqual(unparsed.length, 0);
});

test('broken lines do not kill the rest', () => {
  const text = '{"rule":{"level":3},"agent":{"name":"A"}}\n{ to nie json\n{"rule":{"level":5},"agent":{"name":"B"}}';
  const { events, unparsed } = parseLogText(text);
  assertEqual(events.length, 2);
  assertEqual(unparsed.length, 1);
});

test('polish characters survive parsing', () => {
  const { events } = parseLogText('2026-12-06 17:44:43,684 INFO : org.graylog2.X - Zażółć gęślą jaźń');
  assertEqual(events[0].message, 'Zażółć gęślą jaźń');
});
```

- [ ] **Step 2: Uruchom testy, żeby zobaczyć błąd**

Run: `node tests/run.js`
Expected: FAIL - `parseLogText is not a function` (lub brak eksportu).

- [ ] **Step 3: Zaimplementuj resztę `parser.js`**

- `severityFromSyslogLevel`: 0-2 `critical`, 3-4 `warning`, 5 `notice`, 6-7 `info`, null → `info`.
- `parseGelfEvent`: `host`, `message = full_message ?? short_message ?? ''`, `time` z `timestamp` (liczba sekund → ISO przez `new Date(ts * 1000).toISOString()`, string ISO bez zmian), `rule.level = level`, `rule.scale = 'syslog'`, `severity` z `severityFromSyslogLevel(level)`, `extra.facility`.
- `parseRsyslogLine`: regex `^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}:\d{2}:\d{2}) (\S+) ([^\[:\s]+)(?:\[(\d+)\])?: (.*)$`; `host`, `process` (tag bez PID), `message`; `time: null` (RFC3164 nie ma roku); `extra.timestamp_raw` z dopasowanej daty.
- `parseGraylogServerLine`: regex `^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3}) (\w+)\s+: ([\w.$]+) - (.*)$`; poziom INFO→6, WARN→4, ERROR→3, DEBUG→7; `time` jako `YYYY-MM-DDTHH:MM:SS.mmm`, `process` = logger, `message`.
- `parsePlainLine`: `LogEvent` z `source: 'plaintext'`, `message` = cała linia.
- `detectFormat`: najpierw spróbuj `JSON.parse` - jeśli obiekt ma `rule` i (`agent` albo `timestamp`) → `wazuh`; jeśli `version === '1.1'` albo (`host` i (`short_message` albo `message`)) → `gelf`; jeśli JSON się sparsował, ale nie pasuje → `plaintext`; jeśli nie JSON - kolejno regex rsyslog, regex graylog-server, w przeciwnym razie `plaintext`.
- `parseLogText`: podziel tekst na linie; akumuluj wielolinijkowy JSON: jeśli linia zaczyna się od `{` i nie parsuje się od razu, dołączaj kolejne linie, aż `JSON.parse` się uda; jeśli kolejna linia zaczyna się od `{` (a bufor wciąż nieparsuje) - wyślij bufor do `unparsed` i zacznij nowy. Każdą kompletną linię kieruj przez `detectFormat` do właściwego parsera; linia zaczynająca się od `{`, której nie da się sparsować do końca tekstu, trafia do `unparsed`.

- [ ] **Step 4: Uruchom testy, żeby zobaczyć zielone**

Run: `node tests/run.js`
Expected: wszystkie `PASS`.

- [ ] **Step 5: Sprawdź na prawdziwym logu Grayloga**

Run: `node -e "const {parseLogText}=require('./parser.js');const fs=require('fs');const r=parseLogText(fs.readFileSync('samples/graylog-server.log','utf8'));console.log(r.events.length, r.unparsed.length)"`
Expected: `events.length` równe liczbie linii pliku (87), `unparsed.length` 0.

- [ ] **Step 6: Commit**

```bash
git add parser.js tests/parser.test.js
git commit -m "feat: gelf and plaintext parsers, format detection, multiline json"
```

---

### Task 4: Silnik wyjaśnień - model, waga, fallback generyczny

**Files:**
- Create: `rules.js`, `explain.js`, `tests/explain.test.js`, `tests/fixtures.js`
- Modify: `tests/run.js` (dodać `require('./explain.test.js');`)

**Interfaces:**
- Produces:
  - `rules.js`: `SEVERITY_LABELS: {info:'Informacja', notice:'Uwaga', warning:'Ostrzeżenie', critical:'Krytyczne'}`, `EXPLANATION_RULES: Array<Rule>` (na razie pusta lista),
  - `explain.js`: `explainEvent(event: LogEvent): Explanation` gdzie `Explanation = { headline: string, detail: string, confidence: 'certain'|'likely'|'unknown', severity: Severity, facts: Array<{label: string, value: string}> }`,
  - `tests/fixtures.js`: `makeEvent(overrides?: object): LogEvent` - fabryka pełnego zdarzenia z nadpisaniami (płytkie scalanie, `rule` scalane osobno).
- Consumes: `SEVERITY_LABELS` z `rules.js`, `LogEvent` z `parser.js`.

- [ ] **Step 1: Napisz testy (czerwone)**

`tests/explain.test.js`:

```js
const { test, assertEqual } = require('./assert.js');
const { makeEvent } = require('./fixtures.js');
const { explainEvent } = require('../explain.js');
const { SEVERITY_LABELS } = require('../rules.js');

test('severity labels are Polish', () => {
  assertEqual(SEVERITY_LABELS.critical, 'Krytyczne');
  assertEqual(SEVERITY_LABELS.warning, 'Ostrzeżenie');
});

test('unknown event keeps facts and marks unknown confidence', () => {
  const ev = makeEvent({ host: 'WEB-01', rule: { id: '1', name: 'Some strange alert', level: 5 } });
  const ex = explainEvent(ev);
  assertEqual(ex.confidence, 'unknown');
  assertEqual(ex.severity, ev.severity);
  const hostFact = ex.facts.find((f) => f.label === 'Host');
  assertEqual(hostFact.value, 'WEB-01');
});

test('firedtimes is mentioned in detail', () => {
  const ev = makeEvent({ extra: { firedtimes: 8 } });
  const ex = explainEvent(ev);
  assertMatch(ex.detail, /8 razy/);
});
```

(Uzupełnij import o `assertMatch`.)

- [ ] **Step 2: Uruchom testy, żeby zobaczyć błąd**

Run: `node tests/run.js`
Expected: FAIL - `Cannot find module './fixtures.js'`.

- [ ] **Step 3: Zaimplementuj `tests/fixtures.js`, `rules.js`, `explain.js`**

- `fixtures.js`: pełny domyślny `LogEvent` (`severity: 'info'`, puste `rule`) + `Object.assign` z nadpisaniami; `rule` scalane z domyślnym `{ id: null, name: null, groups: [], level: null, scale: null }`.
- `rules.js`: `SEVERITY_LABELS` (wartości dokładnie jak w Interfaces) + `EXPLANATION_RULES = []` + guard eksportu.
- `explain.js`:
  - `buildFacts(event)`: dodaje `Host`, `Czas` (gdy `time`), `Użytkownik`, `Adres IP`, `Proces`, `Reguła` (`"${rule.name} (${rule.id})"` gdy oba), `Poziom` - tylko dla niepustych wartości.
  - `explainEvent`: przejdź `EXPLANATION_RULES` po kolei; dopasowanie: jeśli reguła ma `groups` - któryś z grup zdarzenia musi pasować; jeśli ma `pattern` - regex testowany na `rule.name + ' ' + message`; oba pola naraz = warunek AND. Pierwsza pasująca reguła daje `headline`, `detail`, `confidence`. Brak dopasowania → `headline: 'Nierozpoznane zdarzenie'`, `detail: 'Nie umiem jednoznacznie wyjaśnić tego wpisu - poniżej fakty i surowa treść.'`, `confidence: 'unknown'`.
  - Po wyjaśnieniu: jeśli `event.extra.firedtimes > 1` dopisz do `detail` zdanie `To zdarzenie powtórzyło się 8 razy.` (dokładna liczba z pola).
  - Kontekst zdarzenia (host, user, ip) dopisuj do `detail` zdaniem: `Miejsce: X. Użytkownik: Y. Adres: Z.` - tylko dla obecnych wartości.

- [ ] **Step 4: Uruchom testy, żeby zobaczyć zielone**

Run: `node tests/run.js`
Expected: wszystkie `PASS`.

- [ ] **Step 5: Commit**

```bash
git add rules.js explain.js tests/fixtures.js tests/explain.test.js tests/run.js
git commit -m "feat: explanation model with severity labels and generic fallback"
```

---

### Task 5: Słownik reguł - Wazuh, Windows, frazy plaintext

**Files:**
- Modify: `rules.js` (wypełnienie `EXPLANATION_RULES`), `tests/explain.test.js`
- Modify: `parser.js` tylko jeśli test na próbkach ujawni brakujące pola (nie przewidywane)

**Interfaces:**
- Produces: `EXPLANATION_RULES: Array<{ groups?: string[], pattern?: RegExp, headline: string, detail: string, confidence: 'certain'|'likely' }>` - kolejność listy = priorytet (pierwsza pasująca wygrywa).
- Consumes: `explainEvent`, `parseLogText`.

- [ ] **Step 1: Napisz testy (czerwone)**

Dopisz do `tests/explain.test.js`:

```js
const fs = require('fs');
const path = require('path');
const { parseLogText } = require('../parser.js');
const { assertTrue } = require('./assert.js');

test('group rule: authentication failure is explained as certain', () => {
  const ev = makeEvent({
    host: 'WEB-01', user: 'root', ip: '10.0.0.5', severity: 'warning',
    rule: { groups: ['authentication_failed'], name: 'sshd: authentication failed', level: 10, scale: 'wazuh' },
  });
  const ex = explainEvent(ev);
  assertEqual(ex.confidence, 'certain');
  assertEqual(ex.headline, 'Nieudana próba logowania');
  assertMatch(ex.detail, /root/);
  assertMatch(ex.detail, /10\.0\.0\.5/);
});

test('group rule wins over phrase rule', () => {
  const ev = makeEvent({ rule: { groups: ['authentication_failed'], name: 'Failed password for root', level: 10, scale: 'wazuh' } });
  assertEqual(explainEvent(ev).confidence, 'certain');
});

test('phrase rule: failed password in plaintext is likely', () => {
  const ev = makeEvent({ message: 'Failed password for root from 10.0.0.5 port 4242 ssh2', severity: 'warning' });
  const ex = explainEvent(ev);
  assertEqual(ex.confidence, 'likely');
  assertMatch(ex.headline, /hasło/i);
});

test('sca event is explained as configuration check', () => {
  const ev = makeEvent({
    rule: { groups: ['sca'], name: 'CIS Benchmark for Amazon Linux 2023 Benchmark v1.0.0.: Ensure...', level: 7, scale: 'wazuh' },
  });
  const ex = explainEvent(ev);
  assertEqual(ex.confidence, 'certain');
  assertMatch(ex.headline, /kontrol/i);
});

test('real wazuh sample: nearly all events are explained', () => {
  const text = fs.readFileSync(path.join(__dirname, '..', 'samples', 'wazuh-alerts.jsonl'), 'utf8');
  const { events, unparsed } = parseLogText(text);
  assertEqual(unparsed.length, 0);
  assertEqual(events.length, 379);
  const explained = events.filter((ev) => explainEvent(ev).confidence !== 'unknown');
  assertTrue(explained.length / events.length >= 0.95, `explained ${explained.length}/${events.length}`);
});
```

- [ ] **Step 2: Uruchom testy, żeby zobaczyć błąd**

Run: `node tests/run.js`
Expected: FAIL - `expected 'Nierozpoznane zdarzenie', got ...` / `Nieudana próba logowania` itd.

- [ ] **Step 3: Wypełnij `EXPLANATION_RULES`**

Kolejność i treść (to są decyzje produktowe - trzymaj je dokładnie):

| # | match | headline | detail | confidence |
|---|-------|----------|--------|------------|
| 1 | groups: `authentication_failures` | Wiele nieudanych logowań | Powtarzające się nieudane logowania - typowy sygnał ataku zgadywania hasła (brute force). | certain |
| 2 | groups: `authentication_failed` | Nieudana próba logowania | Ktoś próbował się zalogować, ale próba została odrzucona - np. błędne hasło. Jeśli powtarza się to często z jednego adresu, może to być próba włamania. | certain |
| 3 | groups: `authentication_success` | Udane logowanie | Ktoś zalogował się poprawnie. Jeśli to nie Ty lub nie znasz użytkownika, warto sprawdzić. | certain |
| 4 | groups: `sca` | Kontrola zgodności konfiguracji (SCA) | Automatyczny skaner sprawdził ustawienia systemu pod kątem dobrych praktyk bezpieczeństwa (np. benchmark CIS). Szczegóły wyniku poniżej. | certain |
| 5 | groups: `rootcheck` | Podejrzana zmiana w systemie (rootcheck) | Wazuh sprawdził system pod kątem śladów włamania: ukryte pliki, podejrzane procesy, zmiany w kluczowych plikach. | certain |
| 6 | groups: `vulnerability-detector` | Wykryto podatność w oprogramowaniu | Skaner znalazł podatne oprogramowanie na maszynie - warto zaktualizować. | certain |
| 7 | pattern: `/\bfailed password\b/i` | Nieudane logowanie hasłem | Serwer odrzucił próbę logowania - ktoś podał złe hasło lub nieznanego użytkownika. | likely |
| 8 | pattern: `/\baccepted password\b/i` | Udane logowanie hasłem | Ktoś zalogował się poprawnie przez hasło. | likely |
| 9 | pattern: `/\binvalid user\b/i` | Próba logowania nieznanym użytkownikiem | Ktoś użył nazwy użytkownika, która nie istnieje - częsty element skanowania lub ataku. | likely |
| 10 | pattern: `/connection refused/i` | Połączenie odrzucone | Próba połączenia została odrzucona - usługa nie działa na tym porcie albo blokuje źródło. | likely |
| 11 | pattern: `/(timed? ?out)/i` | Przekroczono czas operacji | Operacja trwała zbyt długo i została przerwana - zwykle problem sieci lub obciążenia. | likely |
| 12 | pattern: `/(access|permission) denied/i` | Odmowa dostępu | System odmówił dostępu do jakiegoś zasobu. | likely |
| 13 | pattern: `/Windows Workstation Logon Success/i` | Udane logowanie do Windows | Ktoś zalogował się na komputerze z Windows. | certain |
| 14 | pattern: `/Service startup type was changed/i` | Zmieniono typ uruchamiania usługi | Konfiguracja usługi Windows została zmieniona - robić to może administrator, ale też złośliwe oprogramowanie. | likely |
| 15 | pattern: `/Software protection service scheduled successfully/i` | Zaplanowano zadanie ochrony oprogramowania | Usługa ochrony licencji/oprogramowania Windows wykonała rutynową czynność. | likely |
| 16 | pattern: `/Non service account logged off/i` | Wylogowanie użytkownika | Konto użytkownika zostało wylogowane z Windows. | certain |
| 17 | pattern: `/Windows System error event/i` | Błąd systemu Windows | System Windows zgłosił błąd - szczegóły w rozwinięciu wpisu. | certain |
| 18 | pattern: `/Special privileges assigned to new logon/i` | Nadano uprawnienia przy logowaniu | Przy logowaniu proces dostał specjalne uprawnienia systemowe - standardowe dla usług, podejrzane w nietypowym kontekście. | likely |
| 19 | pattern: `/New Windows Service Created/i` | Utworzono nową usługę Windows | W systemie powstała nowa usługa - często robią to instalatory, bywa też metodą utrzymania złośliwego oprogramowania. | likely |
| 20 | groups: `windows_security` | Zdarzenie bezpieczeństwa Windows | Windows zapisał zdarzenie związane z bezpieczeństwem (logowanie, uprawnienia, usługi). | certain |
| 21 | groups: `windows_application` | Zdarzenie aplikacji Windows | Windows zgłosił zdarzenie z dziennika aplikacji. | certain |
| 22 | groups: `windows_system` | Zdarzenie systemu Windows | Windows zgłosił zdarzenie z dziennika systemowego (np. zmiana usługi). | certain |
| 23 | groups: `windows` | Zdarzenie z komputera Windows | Zdarzenie pochodzi z monitoringu Windows. | certain |
| 24 | groups: `ossec` | Zdarzenie wewnętrzne Wazuh | Wewnętrzne zdarzenie systemu Wazuh - zwykle dotyczy działania samego monitoringu. | certain |

Reguły 13-19 muszą być PRZED 20-23 - dlatego ogólne reguły `windows*` są na końcu. Reguły 7-12 działają też dla `rule.name` (regex testowany na nazwie i treści).

- [ ] **Step 4: Uruchom testy, żeby zobaczyć zielone**

Run: `node tests/run.js`
Expected: wszystkie `PASS`, w tym test na próbce: co najmniej 95% z 379 zdarzeń wyjaśnionych.

- [ ] **Step 5: Commit**

```bash
git add rules.js tests/explain.test.js
git commit -m "feat: wazuh, windows and plaintext explanation dictionary"
```

---

### Task 6: Interfejs - wejście, parsowanie, karty wyników

**Files:**
- Create: `app.js`, `tests/app.test.js`
- Modify: `index.html` (pełna struktura), `styles.css` (layout i kolory wagi), `tests/run.js` (dodać `require('./app.test.js');`)

**Interfaces:**
- Produces (czyste funkcje w `app.js`, eksportowane guardem):
  - `filterEvents(events: LogEvent[], options?: { onlyImportant?: boolean, query?: string }): LogEvent[]`
  - `summarize(events: LogEvent[]): { total: number, important: number, bySeverity: { info: number, notice: number, warning: number, critical: number } }`
  - `RENDER_BATCH = 100`
  - Funkcje DOM (nieeksportowane): `renderEventCard(event: LogEvent): HTMLElement`, `renderResults(events: LogEvent[]): void`, `init(): void` - wywoływane tylko gdy `typeof document !== 'undefined'`.
- Consumes: `parseLogText` (parser.js), `explainEvent` (explain.js), `SEVERITY_LABELS` (rules.js).

- [ ] **Step 1: Napisz testy czystych funkcji (czerwone)**

`tests/app.test.js`:

```js
const { test, assertEqual } = require('./assert.js');
const { makeEvent } = require('./fixtures.js');
const { filterEvents, summarize } = require('../app.js');

test('filter: only important keeps warning and critical', () => {
  const evs = ['info', 'warning', 'critical', 'notice'].map((s) => makeEvent({ severity: s }));
  assertEqual(filterEvents(evs, { onlyImportant: true, query: '' }).length, 2);
});

test('filter: query matches host, message and raw case-insensitively', () => {
  const evs = [makeEvent({ host: 'WEB-01' }), makeEvent({ message: 'Failed password' }), makeEvent({ raw: 'DROP TABLE' })];
  assertEqual(filterEvents(evs, { onlyImportant: false, query: 'web' }).length, 1);
  assertEqual(filterEvents(evs, { onlyImportant: false, query: 'failed' }).length, 1);
  assertEqual(filterEvents(evs, { onlyImportant: false, query: 'drop' }).length, 1);
});

test('summarize counts severities and important events', () => {
  const s = summarize([makeEvent({ severity: 'info' }), makeEvent({ severity: 'critical' }), makeEvent({ severity: 'critical' })]);
  assertEqual(s.total, 3);
  assertEqual(s.important, 2);
  assertEqual(s.bySeverity.critical, 2);
  assertEqual(s.bySeverity.warning, 0);
});
```

- [ ] **Step 2: Uruchom testy, żeby zobaczyć błąd**

Run: `node tests/run.js`
Expected: FAIL - `Cannot find module '../app.js'` (lub brak eksportu).

- [ ] **Step 3: Zaimplementuj czyste funkcje w `app.js`**

- `filterEvents`: gdy `onlyImportant` - zostaw `severity === 'warning' || severity === 'critical'`; gdy `query` niepuste - zostaw zdarzenia, których `host`, `message`, `raw` lub `rule.name` zawierają zapytanie (bez wielkości liter).
- `summarize`: policz `total`, `important` (warning + critical), `bySeverity` z zerami dla brakujących kategorii.
- Na końcu guard eksportu; `init()` wywoływane tylko pod `typeof document !== 'undefined'`.

- [ ] **Step 4: Uruchom testy, żeby zobaczyć zielone**

Run: `node tests/run.js`
Expected: wszystkie `PASS`.

- [ ] **Step 5: Zbuduj strukturę UI w `index.html`**

Sekcje: nagłówek z tytułem i podtytułem, `<textarea id="log-input">` z placeholderem, przyciski `<button id="translate-btn">Wyjaśnij</button>`, `<button id="clear-btn">Wyczyść</button>`, ukryty `<input type="file" id="file-input" accept=".log,.txt,.json,.jsonl">` z etykietą "Wczytaj plik", na dole skrypty w kolejności: `rules.js`, `parser.js`, `explain.js`, `ai.js` (dopiero Task 8), `app.js`. Sekcje `#summary` i `#results` na wyniki.

- [ ] **Step 6: Zaimplementuj renderowanie w `app.js`**

- `renderEventCard(event)`: `<article class="event-card severity--{severity}">` z badge wagi (`SEVERITY_LABELS`), `<h3>` = `headline`, `<p>` = `detail`, pasek faktów (`<span class="fact"><b>Host:</b> win-demo-01</span>`), `<details>` "Pokaż szczegóły" z `<pre>` = `raw` + lista pól `rule`/`extra`; znacznik pewności: "pewne" / "prawdopodobne" / "nierozpoznane" z odpowiednią klasą.
- `renderResults(events)`: wyczyść `#results`, renderuj pierwsze `RENDER_BATCH` kart; jeśli zdarzeń więcej - na dole przycisk "Pokaż więcej", który dorenderowuje kolejną porcję.
- Obsługa "Wyjaśnij": `parseLogText(textarea.value)`, render wyników, komunikat o liniach z `unparsed` (np. `1 linia nie została rozpoznana`) w `#summary`.
- "Wczytaj plik": `FileReader` → tekst do textarea → to samo co "Wyjaśnij".
- Drag & drop pliku na textarea (zdarzenia `dragover`/`drop`).

- [ ] **Step 7: Dopisz style w `styles.css`**

Karty z lewym paskiem koloru: `.severity--info` szary, `.severity--notice` niebieski, `.severity--warning` bursztynowy, `.severity--critical` czerwony. Badge wagi w tym samym kolorze. Layout jednokolumnowy, maks. szerokość ~1000px, czytelna czcionka, `<pre>` z zawijaniem.

- [ ] **Step 8: Weryfikacja ręczna w przeglądarce**

Otwórz `index.html` (podwójnym klikiem). Wklej 3 pierwsze linie z `samples/wazuh-alerts.jsonl` → kliknij "Wyjaśnij". Oczekiwane: 3 karty z nagłówkami po polsku, kolor paska wg wagi, fakty (Host: win-demo-01 / wazuh.manager itd.), szczegóły rozwijalne. Wklej uszkodzoną linię między dwiema poprawnymi → 2 karty + komunikat "1 linia nie została rozpoznana". Wczytaj `samples/wazuh-alerts.jsonl` przez "Wczytaj plik" → 100 kart + "Pokaż więcej".

- [ ] **Step 9: Commit**

```bash
git add index.html styles.css app.js tests/app.test.js tests/run.js
git commit -m "feat: web ui with input handling and event cards"
```

---

### Task 7: Filtrowanie, wyszukiwanie, pasek podsumowania, leniwe renderowanie

**Files:**
- Modify: `index.html` (pasek filtrów), `app.js` (wiring filtrów), `styles.css` (pasek filtrów)

**Interfaces:**
- Consumes: `filterEvents`, `summarize`, `RENDER_BATCH` (Task 6).
- Produces: elementy `#query` (input search), `#only-important` (checkbox), `#summary-counts`; re-render wyników po każdej zmianie filtrów.

- [ ] **Step 1: Dodaj pasek filtrów do `index.html`**

W `#summary`: `<span id="summary-counts">`, `<input type="search" id="query" placeholder="Szukaj w logach...">`, `<label><input type="checkbox" id="only-important"> tylko ważne</label>`.

- [ ] **Step 2: Podłącz filtry w `app.js`**

Trzymaj ostatni wynik parsowania w stanie aplikacji (`let currentEvents = []`). Po każdym `input`/`change` na `#query` lub `#only-important` licz `filterEvents(currentEvents, {...})` i wołaj `renderResults`. `#summary-counts` pokazuje `"{total} zdarzeń · {important} wymaga uwagi"` z `summarize`.

- [ ] **Step 3: Weryfikacja ręczna - filtrowanie**

Otwórz `index.html`, wczytaj `samples/wazuh-alerts.jsonl`. Wpisz `win-demo-01` w szukajkę → tylko karty z win-demo-01. Zaznacz "tylko ważne" → zostają wyłącznie warning/critical. Wyczyść filtr → wraca pełna lista.

- [ ] **Step 4: Weryfikacja ręczna - duże wejście**

Run (wygeneruj 10k linii):
```powershell
$line = '{"version":"1.1","host":"h","short_message":"test","timestamp":1765000000,"level":6}'
1..10000 | ForEach-Object { $line } | Set-Content F:\TGZ\big-test.log
```
Wczytaj `big-test.log` w aplikacji. Oczekiwane: interfejs nie zamarza (renderowanych 100 kart), "Pokaż więcej" dorenderowuje kolejną porcję, licznik pokazuje 10 000 zdarzeń. Po sprawdzeniu usuń `big-test.log`.

- [ ] **Step 5: Commit**

```bash
git add index.html app.js styles.css
git commit -m "feat: filtering, search and lazy rendering"
```

---

### Task 8: Opcjonalne AI

**Files:**
- Create: `ai.js`, `tests/ai.test.js`
- Modify: `index.html` (panel ustawień AI + skrypt `ai.js`), `app.js` (przycisk AI na karcie, obsługa błędów), `styles.css`, `tests/run.js` (dodać `require('./ai.test.js');`)

**Interfaces:**
- Produces:
  - `AI_DEFAULTS = { endpoint: 'http://localhost:11434/v1', model: 'llama3.2' }`
  - `buildAIMessages(event: LogEvent, explanation: Explanation): Array<{role: 'system'|'user', content: string}>`
  - `explainWithAI(event: LogEvent, explanation: Explanation, config: { endpoint: string, model: string, apiKey?: string }, fetchImpl?: Function): Promise<string>`
- Consumes: `explainEvent`, `makeEvent` (testy), `LogEvent`.

- [ ] **Step 1: Napisz testy (czerwone)**

`tests/ai.test.js`:

```js
const { test, assertEqual, assertTrue } = require('./assert.js');
const { makeEvent } = require('./fixtures.js');
const { explainEvent } = require('../explain.js');
const { explainWithAI, buildAIMessages } = require('../ai.js');

test('ai: posts single log line to OpenAI-compatible endpoint', async () => {
  let captured = null;
  const fakeFetch = async (url, options) => {
    captured = { url, body: JSON.parse(options.body), headers: options.headers };
    return { ok: true, status: 200, json: async () => ({ choices: [{ message: { content: 'Krótko: nieudane logowanie.' } }] }) };
  };
  const ev = makeEvent({ raw: '{"single":"line"}' });
  const answer = await explainWithAI(ev, explainEvent(ev), { endpoint: 'http://localhost:11434/v1/', model: 'llama3.2' }, fakeFetch);
  assertEqual(answer, 'Krótko: nieudane logowanie.');
  assertEqual(captured.url, 'http://localhost:11434/v1/chat/completions');
  assertEqual(captured.body.model, 'llama3.2');
  const userMsg = captured.body.messages.find((m) => m.role === 'user').content;
  assertTrue(userMsg.includes('{"single":"line"}'));
});

test('ai: messages contain only the one event, never a whole file', () => {
  const ev = makeEvent({ raw: 'LINE-A' });
  const msgs = buildAIMessages(ev, explainEvent(ev));
  const text = msgs.map((m) => m.content).join('\n');
  assertTrue(text.includes('LINE-A'));
  assertTrue(!text.includes('LINE-B'));
});

test('ai: http error becomes a readable error', async () => {
  const fakeFetch = async () => ({ ok: false, status: 404, json: async () => ({}) });
  let err = null;
  try {
    await explainWithAI(makeEvent({}), explainEvent(makeEvent({})), { endpoint: 'http://x/v1', model: 'm' }, fakeFetch);
  } catch (e) {
    err = e;
  }
  assertTrue(err !== null);
  assertTrue(/404/.test(err.message));
});

test('ai: api key is sent as bearer token when provided', async () => {
  let captured = null;
  const fakeFetch = async (url, options) => {
    captured = options;
    return { ok: true, status: 200, json: async () => ({ choices: [{ message: { content: 'ok' } }] }) };
  };
  await explainWithAI(makeEvent({}), explainEvent(makeEvent({})), { endpoint: 'http://x/v1', model: 'm', apiKey: 'sekret' }, fakeFetch);
  assertEqual(captured.headers.Authorization, 'Bearer sekret');
});
```

- [ ] **Step 2: Uruchom testy, żeby zobaczyć błąd**

Run: `node tests/run.js`
Expected: FAIL - `Cannot find module '../ai.js'`.

- [ ] **Step 3: Zaimplementuj `ai.js`**

- `buildAIMessages`: system prompt po polsku: "Jesteś pomocnikiem, który tłumaczy techniczne logi osobom nietechnicznym. Odpowiadaj po polsku, krótko (2-3 zdania), bez żargonu. Wyjaśnij, co się stało i czy to ważne."; user content: `Surowy log:\n${event.raw}\n\nWstępne wyjaśnienie: ${explanation.headline}` (+ fakty host/user/ip gdy są).
- `explainWithAI`: URL = `endpoint` bez końcowego `/` + `/chat/completions`; body `{ model, messages, temperature: 0.2, max_tokens: 300 }`; nagłówki `Content-Type: application/json` + `Authorization: Bearer {apiKey}` gdy klucz. Gdy `!response.ok` → rzuć `Error('Model odpowiedział błędem (HTTP ' + status + ')')`. Zwróć `data.choices[0].message.content.trim()`.

- [ ] **Step 4: Uruchom testy, żeby zobaczyć zielone**

Run: `node tests/run.js`
Expected: wszystkie `PASS`.

- [ ] **Step 5: Dodaj panel AI i przyciski w UI**

`index.html`: `<details id="ai-settings">` z summary "Ustawienia AI (opcjonalne)": checkbox `#ai-enabled`, input `#ai-endpoint` (wartość z `AI_DEFAULTS.endpoint`), input `#ai-model` (wartość `AI_DEFAULTS.model`), input `#ai-key` type password (placeholder "klucz API (opcjonalnie)"), akapit ostrzeżenia: "Po włączeniu AI wybrane linie logów zostaną wysłane do wskazanego modelu. Nie wysyłaj logów z danymi wrażliwymi, jeśli nie ufasz endpointowi."

`app.js`: gdy `#ai-enabled` zaznaczone, każda karta dostaje przycisk "Wyjaśnij przez AI"; klik → disabled przycisku + "Liczę...", wynik dopisany do karty z etykietą "Wyjaśnienie AI:", błąd wyświetlony w karcie na czerwono (nie w `alert()`, nie wywala aplikacji). Wartości pól czytane przy każdym kliknięciu (nic nie jest zapisywane poza pamięcią strony).

- [ ] **Step 6: Weryfikacja ręczna**

Otwórz `index.html` → panel AI jest domyślnie zwinięty, checkbox odznaczony. Włącz AI bez działającego modelu, kliknij "Wyjaśnij przez AI" na karcie → czytelny błąd w karcie. (Jeśli Ollama działa lokalnie: z modelem → odpowiedź pojawia się pod kartą.) Odśwież stronę → AI znowu wyłączone (nic nie zapamiętane).

- [ ] **Step 7: Commit**

```bash
git add ai.js tests/ai.test.js index.html app.js styles.css tests/run.js
git commit -m "feat: optional AI explanation per event"
```

---

### Task 9: README i końcowa weryfikacja end-to-end

**Files:**
- Create: `README.md`

- [ ] **Step 1: Napisz `README.md` (po polsku)**

Sekcje: co to jest, jak uruchomić (otwórz `index.html` w przeglądarce - bez instalacji), jak używać (wklej / wczytaj plik / filtry), obsługiwane formaty logów, opcjonalne AI (jak skonfigurować Ollama lub inny endpoint OpenAI-compatible, co dokąd trafia: tylko pojedyncza linia, klucz trzymany w pamięci), prywatność, jak uruchomić testy (`node tests/run.js`), struktura plików.

- [ ] **Step 2: Uruchom pełny zestaw testów**

Run: `node tests/run.js`
Expected: wszystkie `PASS`, `0 failed`.

- [ ] **Step 3: Weryfikacja end-to-end w przeglądarce**

Otwórz `index.html`: wczytaj `samples/wazuh-alerts.jsonl` → karty z polskimi wyjaśnieniami, filtr "tylko ważne" działa; wczytaj `samples/graylog-server.log` → karty zdarzeń serwera Graylog; AI wyłączone domyślnie; w konsoli przeglądarki brak błędów JS.

- [ ] **Step 4: Commit**

```bash
git add README.md
git commit -m "docs: readme with usage, formats and privacy notes"
```

---

## Self-Review

- **Pokrycie specu:** input (T3, T6), formaty Wazuh/GELF/RFC3164/Graylog/plain (T2, T3), polskie wyjaśnienia + pewność (T4, T5), waga/kolor (T2, T6), szczegóły techniczne zwijane (T6), filtry/licznik (T7), leniwe renderowanie (T6, T7), AI opcjonalne z prywatnością (T8), bez zależności i build (wszędzie), próbki realne (T5), testy (każdy task).
- **Review Focus → testy:** (1) wielolinijkowy JSON → T3; (2) uszkodzona linia → T3 + ręczna T6; (3) duże wejście → ręczna T7; (4) polskie znaki → T3 + ręczna T6; (5) AI w złym stanie → T8 (błąd HTTP) + ręczna T8.
- **Spójność typów:** `LogEvent` zdefiniowany raz w T2 i używany w T4-T8; `Severity` te same literały wszędzie; `Explanation` z T4 używany w T8.
- **Proporcja:** plan trzyma sygnatury i decyzje (tabele, assercje), a nie pełne implementacje.
