#!/usr/bin/env node
/**
 * Cross-browser smoke (dev only). Installs nothing into the project:
 *
 *   npm install --no-save playwright
 *   npx playwright install firefox webkit
 *   node tools/cross-browser.js
 *
 * Opens index.html from disk in Firefox and WebKit (Chromium is covered by
 * the in-app browser), runs a short flow and fails on any page error.
 */
const path = require('path');
const { pathToFileURL } = require('url');
const { firefox, webkit } = require('playwright');

const MIXED_LOG = [
  'Dec  6 21:52:49 web-01 sshd[1234]: Failed password for root from 10.0.0.5 port 4242 ssh2',
  '127.0.0.1 - - [06/Dec/2026:21:52:49 +0100] "GET /index.html HTTP/1.1" 200 512',
  '{"level":"error","msg":"boom","host":"api-01","time":"2026-12-06T21:52:50Z"}',
  '2026-12-06 21:52:51,123 INFO : org.graylog2.X - Started',
  '{"MESSAGE":"Failed to start","PRIORITY":"3","_HOSTNAME":"web-01","__REALTIME_TIMESTAMP":"1700000000000000"}',
].join('\n');

async function run(name, engine) {
  const browser = await engine.launch();
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', (err) => errors.push(`pageerror: ${err.message}`));
  page.on('console', (msg) => {
    if (msg.type() === 'error') errors.push(`console: ${msg.text()}`);
  });

  await page.goto(pathToFileURL(path.join(__dirname, '..', 'index.html')).href);
  const features = await page.evaluate(() => ({
    decompression: typeof DecompressionStream !== 'undefined',
    wasm: typeof WebAssembly !== 'undefined',
    trustedTypes: typeof window.trustedTypes !== 'undefined',
  }));

  await page.fill('#log-input', MIXED_LOG);
  await page.click('#translate-btn');
  await page.waitForTimeout(300);
  const summary = await page.textContent('#summary-counts');
  const cards = await page.locator('.event-card').count();

  await page.selectOption('#lang-select', 'en');
  await page.waitForTimeout(100);
  const headerEn = await page.textContent('h1');

  const advice = await page.locator('.event-advice').first().textContent();
  const risk = await page.locator('.event-risk').first().textContent();
  const masked = await page.evaluate(() => currentMasker().mask('password=abc123 mail anna@example.com'));
  const regexWorks = await page.evaluate(() => {
    const { tokens } = parseSearchQuery('re:failed');
    return tokens.length === 1 && filterEvents(allEvents, { query: 're:failed' }).length >= 1;
  });

  console.log(`\n${name}: cards=${cards} summary=${JSON.stringify(summary)} h1EN=${JSON.stringify(headerEn)}`);
  console.log(`  masked=${JSON.stringify(masked)} regexWorks=${regexWorks} features=${JSON.stringify(features)}`);
  console.log(`  risk=${JSON.stringify(risk)} advice=${JSON.stringify((advice || '').slice(0, 70))}`);
  if (errors.length) {
    console.log(`  ERRORS (${errors.length}):`);
    for (const error of errors) console.log('   -', error.slice(0, 300));
  }
  await browser.close();
  return errors.length === 0;
}

(async () => {
  const results = [];
  results.push(await run('Firefox', firefox));
  results.push(await run('WebKit', webkit));
  process.exitCode = results.every(Boolean) ? 0 : 1;
})();
