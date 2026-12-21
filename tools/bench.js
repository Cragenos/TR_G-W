#!/usr/bin/env node
/**
 * Performance smoke for the hot paths - run after parser/masking changes:
 *
 *   node tools/bench.js            # ~10 MB synthetic log
 *   node tools/bench.js --mb=50    # the file-size limit
 *
 * No dependencies; prints milliseconds per step.
 */
const { parseLogText } = require('../parser.js');
const { explainEvent } = require('../explain.js');
const { createMasker, MASKING_DEFAULTS } = require('../mask.js');
const { filterEvents, groupEvents, buildMarkdownReport } = require('../app.js');

const mbArg = process.argv.find((arg) => arg.startsWith('--mb='));
const megabytes = Math.max(1, Math.min(50, Number(mbArg ? mbArg.split('=')[1] : 10) || 10));

function buildLog() {
  const lines = [];
  let size = 0;
  let i = 0;
  while (size < megabytes * 1024 * 1024) {
    const line = i % 5 === 0
      ? `{"timestamp":"2026-12-0${(i % 6) + 1}T10:00:00.000+0000","rule":{"level":${i % 16},"description":"Failed password for user${i}","id":"57${i % 100}"},"agent":{"name":"host${i % 50}"},"data":{"srcip":"10.0.${i % 250}.${(i * 7) % 250}"},"full_log":"Failed password for user${i} from 10.0.${i % 250}.${(i * 7) % 250}"}`
      : `Dec  6 10:00:00 host${i % 50} sshd[${i}]: Failed password for user${i} from 10.0.${i % 250}.${(i * 7) % 250} port 22 ssh2`;
    lines.push(line);
    size += line.length + 1;
    i++;
  }
  return lines.join('\n');
}

function time(label, fn) {
  const started = process.hrtime.bigint();
  const result = fn();
  const ms = Number(process.hrtime.bigint() - started) / 1e6;
  console.log(`${label.padEnd(28)} ${Math.round(ms)} ms`);
  return result;
}

const text = buildLog();
console.log(`Log: ${megabytes} MB, ${text.split('\n').length} lines\n`);

const { events, unparsed } = time('parse', () => parseLogText(text));
console.log(`  ${events.length} events, ${unparsed.length} unparsed\n`);

const masker = createMasker({ ...MASKING_DEFAULTS, ips: true });
time('mask (all events)', () => {
  for (const ev of events) {
    masker.mask(ev.raw);
    masker.mask(ev.message);
  }
});

time('explain (all events)', () => {
  for (const ev of events) explainEvent(ev);
});

const filtered = time('filter (query + host)', () => filterEvents(events, { query: 'failed', hosts: ['host1'] }));

const groups = time('group', () => groupEvents(filtered, (ev) => ({ headline: explainEvent(ev).headline })));

time('markdown report', () => buildMarkdownReport(groups, explainEvent, { maskText: masker.mask, masked: true, lang: 'pl' }));
