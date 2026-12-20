const fs = require('fs');
const { test, assertEqual } = require('./assert.js');
const { FILES, MANIFEST, sha256 } = require('../tools/verify-integrity.js');

test('integrity manifest matches the runtime files', () => {
  // After an intended change run: node tools/verify-integrity.js --write
  const manifest = JSON.parse(fs.readFileSync(MANIFEST, 'utf8'));
  for (const file of FILES) {
    assertEqual(manifest[file], sha256(file));
  }
});
