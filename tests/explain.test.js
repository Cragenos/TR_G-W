const fs = require('fs');
const path = require('path');
const { test, assertEqual, assertMatch, assertTrue } = require('./assert.js');
const { makeEvent } = require('./fixtures.js');
const { explainEvent } = require('../explain.js');
const { SEVERITY_LABELS } = require('../rules.js');
const { parseLogText } = require('../parser.js');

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
  assertMatch(ex.headline, /hasł/i);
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

test('custom explanation from the user wins over the dictionary', () => {
  const ev = makeEvent({ extra: { customExplanation: 'Moje własne wyjaśnienie' }, rule: { groups: ['windows'] } });
  const ex = explainEvent(ev);
  assertEqual(ex.headline, 'Moje własne wyjaśnienie');
  assertEqual(ex.confidence, 'certain');
});

test('english explanations when lang is en', () => {
  const ev = makeEvent({ rule: { groups: ['authentication_failed'] } });
  const ex = explainEvent(ev, 'en');
  assertEqual(ex.headline, 'Failed login attempt');
  const unknown = explainEvent(makeEvent({}), 'en');
  assertEqual(unknown.headline, 'Unrecognized event');
  const pl = explainEvent(ev);
  assertEqual(pl.headline, 'Nieudana próba logowania');
});
