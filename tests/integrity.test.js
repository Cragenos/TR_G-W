const fs = require('fs');
const path = require('path');
const { test, assertEqual, assertTrue } = require('./assert.js');
const { FILES, MANIFEST, sha256 } = require('../tools/verify-integrity.js');

test('integrity manifest matches the runtime files', () => {
  // After an intended change run: node tools/verify-integrity.js --write
  const manifest = JSON.parse(fs.readFileSync(MANIFEST, 'utf8'));
  for (const file of FILES) {
    assertEqual(manifest[file], sha256(file));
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
