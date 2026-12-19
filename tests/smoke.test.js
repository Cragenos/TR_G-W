const { test, assertEqual, assertTrue } = require('./assert.js');
const { parseLogText } = require('../parser.js');
const { explainEvent } = require('../explain.js');
const {
  filterEvents, groupEvents, detectIncidents,
  buildMarkdownReport, buildCsvReport, buildJsonReport, buildHtmlReport,
} = require('../app.js');
const { createMasker, MASKING_DEFAULTS } = require('../mask.js');

const MIXED_LOG = [
  'Dec  6 21:52:49 web-01 sshd[1234]: Failed password for root from 10.0.0.5 port 4242 ssh2',
  '127.0.0.1 - - [06/Dec/2026:21:52:49 +0100] "GET /index.html HTTP/1.1" 200 512',
  '{"level":"error","msg":"boom","host":"api-01","time":"2026-12-06T21:52:50Z"}',
  '2026-12-06 21:52:51,123 INFO : org.graylog2.X - Started',
  'nieznana linia bez formatu',
].join('\n');

test('harness: passing assertion is registered', () => {
  assertEqual(1 + 1, 2);
});

test('end to end: mixed log -> filter -> groups -> every report format', () => {
  const { events, unparsed } = parseLogText(MIXED_LOG);
  assertEqual(events.length, 5);
  assertEqual(unparsed.length, 0);

  const masker = createMasker({ ...MASKING_DEFAULTS, ips: true });
  const filtered = filterEvents(events, { query: '10.0.0.5' });
  assertEqual(filtered.length, 1);

  const groups = groupEvents(filtered, (ev) => ({ headline: explainEvent(ev).headline }));
  assertEqual(groups.length, 1);
  assertEqual(groups[0].items.length, 1);

  const options = { maskText: masker.mask, masked: masker.enabled };
  const md = buildMarkdownReport(groups, explainEvent, options);
  assertTrue(!md.includes('10.0.0.5'));
  assertTrue(md.includes('[IP-1]'));
  assertTrue(md.includes('[HOST]') || md.includes('web-01'));

  const csv = buildCsvReport(groups, explainEvent, options);
  assertTrue(csv.startsWith('severity,headline,host,events,confidence,detail'));

  const json = JSON.parse(buildJsonReport(groups, explainEvent, options));
  assertEqual(json.length, 1);
  assertEqual(json[0].events, 1);

  const html = buildHtmlReport(groups, explainEvent, options);
  assertTrue(html.startsWith('<!DOCTYPE html>'));
  assertTrue(html.includes('web-01'));

  assertEqual(detectIncidents(events).length, 0);
});
