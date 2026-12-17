const { test, assertEqual, assertDeepEqual, assertMatch } = require('./assert.js');
const {
  parseWazuhEvent,
  severityFromWazuhLevel,
  parseGelfEvent,
  parseRsyslogLine,
  parseGraylogServerLine,
  detectFormat,
  parseLogText,
} = require('../parser.js');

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
