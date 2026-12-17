const { test, assertEqual, assertMatch } = require('./assert.js');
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
