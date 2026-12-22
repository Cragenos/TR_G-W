const { test, assertEqual, assertTrue } = require('./assert.js');
const { parseLogText } = require('../parser.js');
const { createMasker, MASKING_DEFAULTS } = require('../mask.js');
const { parseSearchQuery } = require('../app.js');

// Deterministic PRNG so a failure is reproducible.
function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randomText(rng, length, alphabet = '{}[]"\\\\:,\\t \\n=#<>abc019.@-|/re:host') {
  let out = '';
  for (let i = 0; i < length; i++) out += alphabet[Math.floor(rng() * alphabet.length)];
  return out;
}

test('fuzz: the parser never throws on arbitrary text', () => {
  const rng = mulberry32(42);
  for (let i = 0; i < 200; i++) {
    const text = randomText(rng, 1 + Math.floor(rng() * 400));
    const result = parseLogText(text);
    assertTrue(Array.isArray(result.events));
    assertTrue(Array.isArray(result.unparsed));
    for (const event of result.events) {
      assertEqual(typeof event.raw, 'string');
      assertEqual(typeof event.message, 'string');
    }
  }
});

test('fuzz: masking never throws and is idempotent', () => {
  const rng = mulberry32(7);
  const masker = createMasker({ ...MASKING_DEFAULTS, ips: true, cards: true, pesel: true, iban: true });
  for (let i = 0; i < 200; i++) {
    const text = randomText(rng, 1 + Math.floor(rng() * 200));
    const once = masker.mask(text);
    assertEqual(typeof once, 'string');
    assertEqual(masker.mask(once), once);
  }
});

test('fuzz: the query parser never throws', () => {
  const rng = mulberry32(99);
  for (let i = 0; i < 300; i++) {
    const query = randomText(rng, 1 + Math.floor(rng() * 80), '"\\\\/-:()[]{}*+?|^$ abc host:re:');
    const result = parseSearchQuery(query);
    assertTrue(Array.isArray(result.tokens));
    assertTrue(Array.isArray(result.errors));
  }
});
