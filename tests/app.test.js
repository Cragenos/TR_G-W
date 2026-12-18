const { test, assertEqual, assertDeepEqual, assertMatch, assertTrue } = require('./assert.js');
const zlib = require('zlib');
const { makeEvent } = require('./fixtures.js');
const { filterEvents, summarize, pluralPL, nextTheme, applyCustomRules, annotateWithCustomRules, groupEvents, sortEvents, buildMarkdownReport, detectIncidents, extractGraylogLines, extractWazuhIndexerLines, basicAuth, histogramByTime, topHosts, gunzipText, extractZipEntries, resetFilterState, sanitizeCustomRules, parseCustomRulesFile, serializeCustomRules, mergeCustomRules } = require('../app.js');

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

test('polish plural forms for counts', () => {
  assertEqual(pluralPL(1, 'zdarzenie', 'zdarzenia', 'zdarzeń'), 'zdarzenie');
  assertEqual(pluralPL(3, 'zdarzenie', 'zdarzenia', 'zdarzeń'), 'zdarzenia');
  assertEqual(pluralPL(5, 'zdarzenie', 'zdarzenia', 'zdarzeń'), 'zdarzeń');
  assertEqual(pluralPL(12, 'zdarzenie', 'zdarzenia', 'zdarzeń'), 'zdarzeń');
  assertEqual(pluralPL(22, 'zdarzenie', 'zdarzenia', 'zdarzeń'), 'zdarzenia');
});

test('theme toggles between light and dark', () => {
  assertEqual(nextTheme('light'), 'dark');
  assertEqual(nextTheme('dark'), 'light');
});

test('custom rules turn matching unparsed lines into explained events', () => {
  const unparsed = ['boom line one', 'other garbage'];
  const rules = [{ match: 'boom', headline: 'Wybuch w aplikacji' }];
  const { events, remaining } = applyCustomRules(unparsed, rules);
  assertEqual(events.length, 1);
  assertEqual(events[0].extra.customExplanation, 'Wybuch w aplikacji');
  assertEqual(remaining.length, 1);
});

test('custom rules annotate existing events without mutating them', () => {
  const evs = [makeEvent({ raw: 'ALLOW user alice', message: 'ok' })];
  const rules = [{ match: 'allow user', headline: 'Dozwolony użytkownik' }];
  const out = annotateWithCustomRules(evs, rules);
  assertEqual(out[0].extra.customExplanation, 'Dozwolony użytkownik');
  assertEqual(evs[0].extra.customExplanation, undefined);
});

test('groupEvents groups by headline, host and severity', () => {
  const evs = [makeEvent({ host: 'A', severity: 'info' }), makeEvent({ host: 'A', severity: 'info' }), makeEvent({ host: 'B', severity: 'info' })];
  const explain = () => ({ headline: 'To samo', detail: '', confidence: 'certain', severity: 'info', facts: [] });
  const groups = groupEvents(evs, explain);
  assertEqual(groups.length, 2);
  assertEqual(groups[0].items.length, 2);
  assertEqual(groups[1].items.length, 1);
});

test('groupEvents keeps first-seen order and different headlines apart', () => {
  const evs = [makeEvent({ host: 'A' }), makeEvent({ host: 'A' })];
  const headlines = ['Pierwsze', 'Drugie'];
  let call = 0;
  const explain = () => ({ headline: headlines[call++ % 2], detail: '', confidence: 'certain', severity: 'info', facts: [] });
  const groups = groupEvents(evs, explain);
  assertEqual(groups.length, 2);
  assertEqual(groups[0].headline, 'Pierwsze');
  assertEqual(groups[1].headline, 'Drugie');
});

test('filter: severity, host and source chips', () => {
  const evs = [
    makeEvent({ severity: 'info', host: 'A', source: 'wazuh' }),
    makeEvent({ severity: 'warning', host: 'A', source: 'gelf' }),
    makeEvent({ severity: 'critical', host: 'B', source: 'wazuh' }),
  ];
  assertEqual(filterEvents(evs, { severities: ['warning'] }).length, 1);
  assertEqual(filterEvents(evs, { severities: ['warning', 'critical'] }).length, 2);
  assertEqual(filterEvents(evs, { severities: [] }).length, 3);
  assertEqual(filterEvents(evs, { hosts: ['A'] }).length, 2);
  assertEqual(filterEvents(evs, { sources: ['wazuh'] }).length, 2);
  assertEqual(filterEvents(evs, { hosts: ['A'], severities: ['warning'] }).length, 1);
});

test('sortEvents: severity puts the most serious first, stably', () => {
  const evs = [
    makeEvent({ severity: 'info', raw: 'i1' }),
    makeEvent({ severity: 'critical', raw: 'c1' }),
    makeEvent({ severity: 'warning', raw: 'w1' }),
    makeEvent({ severity: 'critical', raw: 'c2' }),
  ];
  const out = sortEvents(evs, 'severity').map((e) => e.raw);
  assertDeepEqual(out, ['c1', 'c2', 'w1', 'i1']);
});

test('sortEvents: newest by time, events without time go last', () => {
  const evs = [
    makeEvent({ time: '2026-12-06T10:00:00+00:00', raw: 'old' }),
    makeEvent({ time: null, raw: 'none' }),
    makeEvent({ time: '2026-12-06T12:00:00+00:00', raw: 'new' }),
  ];
  assertDeepEqual(sortEvents(evs, 'newest').map((e) => e.raw), ['new', 'old', 'none']);
});

test('detectIncidents finds brute force and success after failures', () => {
  const evs = Array.from({ length: 6 }, () => makeEvent({ ip: '10.0.0.5', rule: { groups: ['authentication_failed'] } }));
  evs.push(makeEvent({ ip: '10.0.0.5', rule: { groups: ['authentication_success'] } }));
  const incidents = detectIncidents(evs);
  assertTrue(incidents.some((i) => /brute force/.test(i.headline)));
  assertTrue(incidents.some((i) => /udany atak/.test(i.headline)));
});

test('detectIncidents stays quiet for unrelated events', () => {
  assertEqual(detectIncidents([makeEvent({ rule: { groups: ['windows'] } })]).length, 0);
  assertEqual(detectIncidents([makeEvent({ ip: '1.2.3.4', rule: { groups: ['authentication_failed'] } })]).length, 0);
});

test('detectIncidents reports success-after-failure only once per address', () => {
  const evs = [
    makeEvent({ ip: '9.9.9.9', rule: { groups: ['authentication_failed'] } }),
    makeEvent({ ip: '9.9.9.9', rule: { groups: ['authentication_success'] } }),
    makeEvent({ ip: '9.9.9.9', rule: { groups: ['authentication_success'] } }),
  ];
  const incidents = detectIncidents(evs).filter((i) => /udany atak/.test(i.headline));
  assertEqual(incidents.length, 1);
});

test('extractGraylogLines keeps json messages and wraps plain ones', () => {
  const data = {
    messages: [
      { message: { message: '{"rule":{"level":3},"agent":{"name":"A"}}', source: 'h1', timestamp: '2026-12-06T10:00:00.000Z' } },
      { message: { message: 'Failed password for root', source: 'h2', timestamp: '2026-12-06T10:00:01.000Z', level: 4 } },
    ],
  };
  const lines = extractGraylogLines(data);
  assertEqual(lines.length, 2);
  assertEqual(lines[0], '{"rule":{"level":3},"agent":{"name":"A"}}');
  const wrapped = JSON.parse(lines[1]);
  assertEqual(wrapped.version, '1.1');
  assertEqual(wrapped.host, 'h2');
  assertEqual(wrapped.short_message, 'Failed password for root');
  assertEqual(wrapped.level, 4);
});

test('extractWazuhIndexerLines returns one json line per hit', () => {
  const data = { hits: { hits: [{ _source: { rule: { level: 3 }, agent: { name: 'A' } } }, { _source: { rule: { level: 5 }, agent: { name: 'B' } } }] } };
  const lines = extractWazuhIndexerLines(data);
  assertEqual(lines.length, 2);
  assertMatch(lines[0], /"rule"/);
});

test('basicAuth encodes credentials including polish characters', () => {
  const header = basicAuth('admin', 'hasło');
  assertEqual(header, 'Basic ' + Buffer.from('admin:hasło', 'utf8').toString('base64'));
});

test('histogramByTime buckets timed events and skips untimed ones', () => {
  const evs = [
    makeEvent({ time: '2026-12-06T10:00:00+00:00' }),
    makeEvent({ time: '2026-12-06T10:05:00+00:00' }),
    makeEvent({ time: '2026-12-06T12:00:00+00:00' }),
    makeEvent({ time: null }),
  ];
  const buckets = histogramByTime(evs, 4);
  assertEqual(buckets.length, 4);
  assertEqual(buckets.reduce((sum, b) => sum + b, 0), 3);
  assertEqual(buckets[0], 2);
  assertEqual(buckets[3], 1);
});

test('histogramByTime handles a single timestamp', () => {
  const buckets = histogramByTime([makeEvent({ time: '2026-12-06T10:00:00+00:00' })], 4);
  assertEqual(buckets.reduce((sum, b) => sum + b, 0), 1);
});

test('resetFilterState clears chips and restores default sort', () => {
  const state = { severities: ['critical'], hosts: ['A'], sources: ['gelf'], sort: 'severity' };
  const returned = resetFilterState(state);
  assertTrue(returned === state);
  assertDeepEqual(state, { severities: [], hosts: [], sources: [], sort: 'original' });
});

test('sanitizeCustomRules trims, drops invalid entries and dedupes matches', () => {
  const rules = sanitizeCustomRules([
    { match: '  ERROR 42 ', headline: ' Błąd 42 ' },
    { match: 'error 42', headline: 'Duplikat' },
    { match: '', headline: 'brak tekstu' },
    { match: 'x' },
    null,
    'nope',
  ]);
  assertDeepEqual(rules, [{ match: 'ERROR 42', headline: 'Błąd 42' }]);
});

test('custom rules export and import round-trip', () => {
  const rules = [{ match: 'BOOM', headline: 'Wybuchło' }, { match: 'ALARM', headline: 'Alarm' }];
  const text = serializeCustomRules(rules);
  const parsed = JSON.parse(text);
  assertEqual(parsed.format, 'log-translator-rules');
  assertEqual(parsed.version, 1);
  assertDeepEqual(parseCustomRulesFile(text), rules);
  assertDeepEqual(parseCustomRulesFile(JSON.stringify(rules)), rules);
});

test('parseCustomRulesFile gives readable errors', () => {
  const cases = [
    ['to nie json', /JSON/],
    ['{"foo":1}', /listy reguł/],
    ['[{"match":""}]', /poprawnych reguł/],
  ];
  for (const [text, pattern] of cases) {
    let err = null;
    try {
      parseCustomRulesFile(text);
    } catch (e) {
      err = e;
    }
    assertTrue(err !== null);
    assertMatch(err.message, pattern);
  }
});

test('mergeCustomRules adds new rules and updates headlines for the same match', () => {
  const existing = [{ match: 'BOOM', headline: 'Stare wyjaśnienie' }, { match: 'ALARM', headline: 'Alarm' }];
  const imported = [
    { match: 'boom', headline: 'Nowe wyjaśnienie' },
    { match: 'ALARM', headline: 'Alarm' },
    { match: 'NOWE', headline: 'Coś nowego' },
  ];
  const result = mergeCustomRules(existing, imported);
  assertEqual(result.added, 1);
  assertEqual(result.updated, 1);
  assertDeepEqual(result.rules, [
    { match: 'BOOM', headline: 'Nowe wyjaśnienie' },
    { match: 'ALARM', headline: 'Alarm' },
    { match: 'NOWE', headline: 'Coś nowego' },
  ]);
});

test('topHosts ranks hosts and drops unknown ones', () => {
  const evs = [makeEvent({ host: 'A' }), makeEvent({ host: 'B' }), makeEvent({ host: 'A' }), makeEvent({ host: null })];
  assertDeepEqual(topHosts(evs, 5), [{ host: 'A', count: 2 }, { host: 'B', count: 1 }]);
});

test('gunzipText decompresses gzip data', async () => {
  const compressed = zlib.gzipSync(Buffer.from('Zażółć gęślą jaźń', 'utf8'));
  assertEqual(await gunzipText(compressed), 'Zażółć gęślą jaźń');
});

const ZIP_FIXTURE_B64 = 'UEsDBBQAAAAIANS0kV2Wk9vsDwAAABEAAAAFAAAAYS5sb2fLycxLVXA05MoB00a8XABQSwMEFAAAAAgA1LSRXZqLjUULAAAACQAAAAUAAABiLmxvZ8vJzMtMVHDi5QIAUEsBAhQAFAAAAAgA1LSRXZaT2+wPAAAAEQAAAAUAAAAAAAAAAAAAAAAAAAAAAGEubG9nUEsBAhQAFAAAAAgA1LSRXZqLjUULAAAACQAAAAUAAAAAAAAAAAAAAAAAMgAAAGIubG9nUEsFBgAAAAACAAIAZgAAAGAAAAAAAA==';

test('extractZipEntries reads text entries from a zip', async () => {
  const entries = await extractZipEntries(Buffer.from(ZIP_FIXTURE_B64, 'base64'));
  assertEqual(entries.length, 2);
  const a = entries.find((e) => e.name === 'a.log');
  assertTrue(a.text.includes('line A1'));
});

test('extractZipEntries rejects data that is not a zip', async () => {
  let err = null;
  try {
    await extractZipEntries(Buffer.from('to nie zip'));
  } catch (e) {
    err = e;
  }
  assertTrue(err !== null);
  assertMatch(err.message, /ZIP/);
});

test('markdown report contains severity sections, headlines and counts', () => {
  const groups = [
    { key: 'k1', headline: 'Nieudana próba logowania', severity: 'critical', host: 'WEB-01', items: [makeEvent({ raw: 'RAW-1' }), makeEvent({ raw: 'RAW-2' })] },
    { key: 'k2', headline: 'Kontrola SCA', severity: 'info', host: null, items: [makeEvent({ raw: 'RAW-3' })] },
  ];
  const explain = () => ({ headline: 'x', detail: 'Szczegóły po ludzku.', confidence: 'certain', severity: 'info', facts: [] });
  const md = buildMarkdownReport(groups, explain);
  assertMatch(md, /# Raport z analizy logów/);
  assertMatch(md, /## Krytyczne/);
  assertMatch(md, /## Informacja/);
  assertMatch(md, /### Nieudana próba logowania ×2/);
  assertMatch(md, /RAW-1/);
  assertTrue(!md.includes('RAW-3') || md.indexOf('RAW-3') > md.indexOf('RAW-1'));
});
