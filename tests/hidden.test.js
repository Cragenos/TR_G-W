const { test, assertEqual, assertTrue } = require('./assert.js');
const { findHiddenContentLines } = require('../hidden.js');

test('hidden: white ANSI foreground and background are flagged with line numbers', () => {
  const text = [
    'normal line',
    'before \u001b[37mwhite on white\u001b[0m after',
    'second \u001b[47mwhite background\u001b[0m',
  ].join('\n');
  const findings = findHiddenContentLines(text);
  assertEqual(findings.length, 2);
  assertEqual(findings[0].line, 2);
  assertEqual(findings[0].kind, 'ansi');
  assertEqual(findings[1].line, 3);
  assertTrue(findings[1].detail.length > 0);
});

test('hidden: conceal, invisible unicode and hidden HTML are flagged', () => {
  const text = [
    'secret \u001b[8mhidden\u001b[0m',
    'zero\u200bwidth and bidi \u202eoverride',
    '<span style="color:white">invisible</span>',
    '<span style="display:none">gone</span>',
  ].join('\n');
  const findings = findHiddenContentLines(text);
  const kinds = findings.map((f) => f.kind);
  assertTrue(kinds.includes('ansi'));
  assertTrue(kinds.includes('unicode'));
  assertTrue(kinds.includes('html'));
  assertEqual(findings.filter((f) => f.line === 2).length, 2);
});

test('hidden: ordinary logs are not flagged', () => {
  const text = [
    'Dec  6 21:52:49 web-01 sshd[1234]: Failed password for root from 10.0.0.5',
    '2026-12-06 10:00:00,123 INFO : org.graylog2.X - Started',
    '{"level":"error","msg":"boom","host":"api-01"}',
    'password=[HASŁO-1] mail [E-MAIL-1]',
  ].join('\n');
  assertEqual(findHiddenContentLines(text).length, 0);
});

test('hidden: the number of findings is capped', () => {
  const text = Array.from({ length: 500 }, () => 'x \u200b y').join('\n');
  const findings = findHiddenContentLines(text);
  assertTrue(findings.length > 0 && findings.length <= 100);
});
