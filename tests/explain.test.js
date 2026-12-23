const fs = require('fs');
const path = require('path');
const { test, assertEqual, assertMatch, assertTrue } = require('./assert.js');
const { makeEvent } = require('./fixtures.js');
const { explainEvent, explainHeadline, formatTime, formatTimeShort } = require('../explain.js');
const { SEVERITY_LABELS } = require('../rules.js');
const { parseLogText, parseAccessLogLine } = require('../parser.js');

test('severity labels are Polish', () => {
  assertEqual(SEVERITY_LABELS.critical, 'Krytyczne');
  assertEqual(SEVERITY_LABELS.warning, 'Ostrzeżenie');
});

test('stormshield: firewall event is explained from the group', () => {
  const ev = parseLogText('2026-12-06T10:00:00+01:00 FW-01 stormshield.network[1234]: id=firewall pri=4 src="10.0.0.5" dst="8.8.8.8" proto="tcp" dport="443" action="block" msg="Connection blocked"').events[0];
  const explanation = explainEvent(ev);
  assertEqual(explanation.headline, 'Zdarzenie zapory sieciowej');
  assertEqual(explanation.confidence, 'certain');
});

test('netgear: bracketed router messages are explained', () => {
  const line = (msg) => parseLogText(`Dec  6 10:00:00 R7000 ${msg}`).events[0];
  assertEqual(explainEvent(line('[Admin login] from source 192.168.1.2')).headline, 'Logowanie do panelu urządzenia');
  assertEqual(explainEvent(line('[Login failed] user: admin from source 192.168.1.2')).headline, 'Nieudane logowanie do urządzenia');
  assertEqual(explainEvent(line('[DHCP IP: (192.168.1.10)] to MAC address AA:BB')).headline, 'Urządzenie dostało adres DHCP');
  assertEqual(explainEvent(line('[LAN access from remote] from 203.0.113.5:51234 to 192.168.1.10:443')).headline, 'Zdalny dostęp do urządzenia');
});

test('hp and dell hardware messages are explained', () => {
  const line = (text) => parseLogText(text).events[0];
  assertEqual(explainEvent(line('Dec  6 10:00:00 srv-1 iLO: Fan 3 speed is out of range')).headline, 'Problem z wentylatorem');
  assertEqual(explainEvent(line('Dec  6 10:00:00 srv-1 iDRAC: Power supply PSU1 lost input')).headline, 'Problem z zasilaniem');
  assertEqual(explainEvent(line('Dec  6 10:00:00 srv-1 iDRAC: Virtual disk 0 is degraded')).headline, 'Problem z macierzą dyskową (RAID)');
  assertEqual(explainEvent(line('Dec  6 10:00:00 srv-1 iLO: Server power restored')).headline, 'Zdarzenie HP iLO');
  assertEqual(explainEvent(line('Dec  6 10:00:00 srv-1 iDRAC: Log in attempt failed')).headline, 'Zdarzenie Dell iDRAC');
});

test('haproxy: load balancer lines are explained', () => {
  const ev = parseLogText('Dec  6 10:00:00 lb-01 haproxy[1234]: 10.0.0.5:1234 [06/Dec/2026:10:00:00.123] http-in be/srv 0/0/0/1/1 200 123 - - ---- 1/1/0/0/0 0/0 "GET / HTTP/1.1"').events[0];
  assertEqual(explainEvent(ev).headline, 'Zdarzenie load balancera HAProxy');
});

test('similar devices: switches, ASA and host firewalls are explained', () => {
  const line = (text) => parseLogText(text).events[0];
  assertEqual(explainEvent(line('Dec  6 10:00:00 sw-01 %LINK-3-UPDOWN: Interface GigabitEthernet1, changed state to up')).headline, 'Zmiana stanu interfejsu sieciowego');
  assertEqual(explainEvent(line('Dec  6 10:01:00 asa %ASA-4-106023: Deny tcp src outside:10.0.0.5/1234 dst inside:8.8.8.8/443')).headline, 'Zdarzenie zapory Cisco ASA');
  assertEqual(explainEvent(line('kernel: [12345.678] [UFW BLOCK] IN=eth0 SRC=10.0.0.5 DST=8.8.8.8 PROTO=TCP DPT=443')).headline, 'Zapora hosta zablokowała połączenie');
});

test('access log: explained as an HTTP request', () => {
  const ev = parseAccessLogLine('127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET /a HTTP/1.0" 200 1');
  const explanation = explainEvent(ev);
  assertEqual(explanation.headline, 'Żądanie HTTP do serwera WWW');
  assertEqual(explanation.confidence, 'certain');
  const en = explainEvent(ev, 'en');
  assertEqual(en.headline, 'HTTP request to a web server');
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

test('formatTime shows timestamps in local time with a raw fallback', () => {
  const iso = '2026-12-06T21:51:34.907+00:00';
  const d = new Date(Date.parse(iso));
  const pad = (n) => String(n).padStart(2, '0');
  const expectedPl = `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()}, ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  const expectedEn = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  assertEqual(formatTime(iso, 'pl'), expectedPl);
  assertEqual(formatTime(iso, 'en'), expectedEn);
  // ISO without a zone is already local wall-clock time
  assertEqual(formatTime('2026-12-06T10:00:05'), '06.12.2026, 10:00:05');
  assertEqual(formatTime('2026-12-06T10:00:05', 'en'), '2026-12-06 10:00:05');
  assertEqual(formatTime('not-a-date'), 'not-a-date');
  assertEqual(formatTime(null), '');
  assertEqual(formatTime(''), '');
});

test('formatTimeShort formats local ms for chart labels', () => {
  const local = new Date(2026, 11, 6, 10, 5, 0).getTime();
  assertEqual(formatTimeShort(local, 'pl'), '06.12 10:05');
  assertEqual(formatTimeShort(local, 'en'), '12-06 10:05');
  assertEqual(formatTimeShort(null), '');
});

test('explanation facts show local time in the chosen language', () => {
  const ev = makeEvent({ time: '2026-12-06T10:00:05' });
  const pl = explainEvent(ev, 'pl').facts.find((f) => f.label === 'Czas');
  assertEqual(pl.value, '06.12.2026, 10:00:05');
  const en = explainEvent(ev, 'en').facts.find((f) => f.label === 'Time');
  assertEqual(en.value, '2026-12-06 10:00:05');
});

test('explanations carry a threat scale and advice', () => {
  const critical = explainEvent(makeEvent({ severity: 'critical' }));
  assertEqual(critical.risk.rank, 4);
  assertEqual(critical.risk.label, 'krytyczna');
  assertTrue(critical.advice.length > 0);
  const en = explainEvent(makeEvent({ severity: 'warning' }), 'en');
  assertEqual(en.risk.rank, 3);
  assertEqual(en.risk.label, 'high');
  assertTrue(en.advice.length > 0);
});

test('known rules give specific advice, unknown events a fallback', () => {
  const brute = explainEvent(makeEvent({ rule: { groups: ['authentication_failures'] } }));
  assertTrue(/MFA|blokuj/i.test(brute.advice));
  const unknown = explainEvent(makeEvent({}));
  assertTrue(unknown.advice.length > 0);
  assertTrue(unknown.advice !== brute.advice);
  const enBrute = explainEvent(makeEvent({ rule: { groups: ['authentication_failures'] } }), 'en');
  assertTrue(/MFA|block/i.test(enBrute.advice));
});

test('explanation facts carry stable keys for filtering', () => {
  const ev = makeEvent({ host: 'web-01', user: 'root', ip: '10.0.0.5' });
  const facts = explainEvent(ev).facts;
  assertEqual(facts.find((f) => f.label === 'Host').key, 'host');
  assertEqual(facts.find((f) => f.label === 'Użytkownik').key, 'user');
  assertEqual(facts.find((f) => f.label === 'Adres IP').key, 'ip');
});

test('explanation facts include parsed extra fields', () => {
  const access = parseAccessLogLine('10.0.0.5 - - [06/Dec/2026:21:52:49 +0100] "POST /login HTTP/1.1" 401 12 "http://ref/x" "Mozilla/5.0"');
  const labels = explainEvent(access).facts.map((f) => f.label);
  assertTrue(labels.includes('Kod odpowiedzi'));
  assertTrue(labels.includes('Rozmiar odpowiedzi'));
  assertTrue(labels.includes('Skąd przyszedł'));
  assertTrue(labels.includes('Przeglądarka'));
  const en = explainEvent(access, 'en').facts.map((f) => f.label);
  assertTrue(en.includes('Status code'));
  assertTrue(en.includes('User agent'));
  const wazuh = makeEvent({ extra: { location: '/var/log/auth.log' } });
  assertTrue(explainEvent(wazuh).facts.some((f) => f.label === 'Lokalizacja' && f.value === '/var/log/auth.log'));
});

test('explainHeadline matches the full explanation headline without building facts', () => {
  const evs = [
    makeEvent({ extra: { customExplanation: 'Moja reguła' } }),
    makeEvent({ rule: { groups: ['authentication_failed'] } }),
    makeEvent({ message: 'Failed password for root' }),
    makeEvent({}),
  ];
  for (const ev of evs) {
    for (const lang of ['pl', 'en']) {
      assertEqual(explainHeadline(ev, lang), explainEvent(ev, lang).headline);
    }
  }
  assertEqual(explainHeadline(evs[3], 'pl'), 'Nierozpoznane zdarzenie');
  assertEqual(explainHeadline(evs[3], 'en'), 'Unrecognized event');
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
