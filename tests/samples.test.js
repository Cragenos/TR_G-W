const fs = require('fs');
const path = require('path');
const { test, assertEqual } = require('./assert.js');
const { parseLogText } = require('../parser.js');

const SAMPLES_DIR = path.join(__dirname, '..', 'samples');

test('every sample log parses without leftover lines', () => {
  for (const file of fs.readdirSync(SAMPLES_DIR)) {
    const text = fs.readFileSync(path.join(SAMPLES_DIR, file), 'utf8');
    const { events, unparsed } = parseLogText(text);
    assertEqual(unparsed.length, 0);
    assertEqual(events.length > 0, true);
  }
});
