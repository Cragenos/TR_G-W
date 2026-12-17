const { test, assertEqual, assertDeepEqual } = require('./assert.js');
const { parseWazuhEvent, severityFromWazuhLevel } = require('../parser.js');

const WAZUH_ALERT = {
  timestamp: '2026-12-06T21:51:34.907+0000',
  rule: { level: 3, description: 'Software protection service scheduled successfully.', id: '60642', firedtimes: 3, groups: ['windows', 'windows_application'] },
  agent: { id: '001', name: 'CKUS', ip: '127.0.0.1' },
  manager: { name: 'wazuh.manager' },
  id: '1796593894.1195142',
  decoder: { name: 'windows_eventchannel' },
  location: 'EventChannel',
};

test('wazuh: basic fields are extracted', () => {
  const ev = parseWazuhEvent(WAZUH_ALERT, JSON.stringify(WAZUH_ALERT));
  assertEqual(ev.source, 'wazuh');
  assertEqual(ev.host, 'CKUS');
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
