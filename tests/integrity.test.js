const fs = require('fs');
const path = require('path');
const { test, assertEqual, assertTrue } = require('./assert.js');
const { FILES, MANIFEST, sha256 } = require('../tools/verify-integrity.js');
const crypto = require('crypto');
const { signManifest, verifyManifest } = require('../tools/sign-integrity.js');

test('integrity manifest matches the runtime files', () => {
  // After an intended change run: node tools/verify-integrity.js --write
  const manifest = JSON.parse(fs.readFileSync(MANIFEST, 'utf8'));
  for (const file of FILES) {
    assertEqual(manifest[file], sha256(file));
  }
});

test('a manifest signature detects tampering', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const data = Buffer.from('{"app.js":"abc"}');
  const signature = signManifest(data, privatePem);
  assertEqual(verifyManifest(data, signature, publicPem), true);
  assertEqual(verifyManifest(Buffer.from('{"app.js":"xyz"}'), signature, publicPem), false);
});

test('the checked-in manifest signature matches integrity.json', () => {
  // Re-sign after every manifest update: node tools/sign-integrity.js
  const manifest = fs.readFileSync(MANIFEST);
  const signature = fs.readFileSync(path.join(__dirname, '..', 'integrity.sig'), 'utf8').trim();
  const publicKey = fs.readFileSync(path.join(__dirname, '..', 'integrity.pub'), 'utf8');
  assertEqual(verifyManifest(manifest, signature, publicKey), true);
});

test('the integrity manifest covers every local script the page loads', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  const scripts = [...html.matchAll(/<script\s+src="([^"]+)"/g)].map((match) => match[1]);
  assertTrue(scripts.length > 0);
  for (const script of scripts) {
    // Remote scripts are forbidden by code-guard; only local files need hashes.
    if (/^(?:https?:)?\/\//.test(script)) continue;
    assertTrue(FILES.includes(script));
  }
});

test('the version shown in the UI matches the newest CHANGELOG entry', () => {
  const changelog = fs.readFileSync(path.join(__dirname, '..', 'CHANGELOG.md'), 'utf8');
  const match = /## \[(\d+\.\d+\.\d+)\]/.exec(changelog);
  assertTrue(match !== null);
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  const shown = /<span class="app-version"[^>]*>v(\d+\.\d+\.\d+)<\/span>/.exec(html);
  assertTrue(shown !== null);
  assertEqual(shown[1], match[1]);
});
