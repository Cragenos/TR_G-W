const { test, assertEqual } = require('./assert.js');
const { makeEvent } = require('./fixtures.js');
const { filterEvents, summarize, pluralPL, nextTheme, applyCustomRules, annotateWithCustomRules, groupEvents } = require('../app.js');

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
