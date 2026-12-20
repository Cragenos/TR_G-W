#!/usr/bin/env node
/**
 * Embed the compiled WASM core into wasm-loader.js as base64.
 *
 *   cd wasm-core
 *   cargo build --release --target wasm32-unknown-unknown
 *   node ../tools/embed-wasm.js
 */
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const ARTIFACT = path.join(ROOT, 'wasm-core', 'target', 'wasm32-unknown-unknown', 'release', 'wasm_core.wasm');
const LOADER = path.join(ROOT, 'wasm-loader.js');

if (!fs.existsSync(ARTIFACT)) {
  console.error(`Brak artefaktu: ${path.relative(ROOT, ARTIFACT)} - najpierw zbuduj wasm-core (cargo build --release --target wasm32-unknown-unknown).`);
  process.exitCode = 1;
} else {
  const base64 = fs.readFileSync(ARTIFACT).toString('base64');
  const source = fs.readFileSync(LOADER, 'utf8');
  const next = source.replace(/const WASM_BASE64 = '[^']*';/, `const WASM_BASE64 = '${base64}';`);
  fs.writeFileSync(LOADER, next);
  console.log(`Osadzono WASM (${base64.length} znaków base64) w wasm-loader.js.`);
}
