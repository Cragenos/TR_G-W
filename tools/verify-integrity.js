#!/usr/bin/env node
/**
 * Integrity check for the app's runtime files.
 *
 *   node tools/verify-integrity.js          # compare files with integrity.json
 *   node tools/verify-integrity.js --write  # regenerate integrity.json
 *
 * Run --write after every intended change, and the plain check on a copy you
 * received from someone else before opening it.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const MANIFEST = path.join(ROOT, 'integrity.json');
const FILES = [
  'index.html',
  'styles.css',
  'i18n.js',
  'wasm-loader.js',
  'hidden.js',
  'soceng.js',
  'rules.js',
  'mask.js',
  'parser.js',
  'explain.js',
  'ai.js',
  'app.js',
];

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT, file))).digest('hex');
}

function writeManifest() {
  const manifest = {};
  for (const file of FILES) manifest[file] = sha256(file);
  fs.writeFileSync(MANIFEST, JSON.stringify(manifest, null, 2) + '\n');
  console.log(`Zapisano ${path.relative(ROOT, MANIFEST)} (${FILES.length} plików).`);
}

function verify() {
  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(MANIFEST, 'utf8'));
  } catch (e) {
    console.error('Brak integrity.json - uruchom: node tools/verify-integrity.js --write');
    process.exitCode = 1;
    return;
  }
  let bad = 0;
  for (const file of FILES) {
    if (!(file in manifest)) {
      console.log('BRAK W MANIFEŚCIE ', file);
      bad++;
      continue;
    }
    const actual = sha256(file);
    if (actual === manifest[file]) {
      console.log('OK               ', file);
    } else {
      console.log('ZMIENIONY        ', file);
      console.log('  oczekiwano:', manifest[file]);
      console.log('  jest:      ', actual);
      bad++;
    }
  }
  if (bad) {
    console.log(`\n${bad} plik(ów) nie zgadza się z manifestem - sprawdź, czy to Twoja zmiana.`);
    process.exitCode = 1;
  } else {
    console.log('\nWszystkie pliki zgodne z manifestem.');
  }
}

if (require.main === module) {
  if (process.argv.includes('--write')) writeManifest();
  else verify();
}

// The test suite reuses the same list and hashing to keep the manifest honest.
module.exports = { FILES, MANIFEST, sha256 };
