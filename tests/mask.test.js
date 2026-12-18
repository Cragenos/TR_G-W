const { test, assertEqual, assertDeepEqual, assertTrue, assertMatch } = require('./assert.js');
const {
  MASKING_DEFAULTS,
  MASKING_SETTINGS_KEY,
  MAX_CUSTOM_PATTERNS,
  sanitizeMaskingSettings,
  maskingSettingsKey,
  isValidMaskingPattern,
  createMasker,
} = require('../mask.js');

test('mask: defaults match the agreed privacy settings', () => {
  assertEqual(MASKING_SETTINGS_KEY, 'maskingSettings');
  assertDeepEqual(MASKING_DEFAULTS, {
    enabled: true,
    secrets: true,
    tokens: true,
    emails: true,
    ips: false,
    customPatterns: [],
  });
  assertDeepEqual(sanitizeMaskingSettings(null), MASKING_DEFAULTS);
  assertEqual(sanitizeMaskingSettings({ enabled: false }).enabled, false);
  assertEqual(sanitizeMaskingSettings({ ips: true }).ips, true);
  assertEqual(sanitizeMaskingSettings({ customPatterns: 'x' }).customPatterns.length, 0);
});

test('mask: custom patterns are validated, trimmed, deduplicated and capped', () => {
  assertEqual(isValidMaskingPattern('\\b\\d{16}\\b'), true);
  assertEqual(isValidMaskingPattern('['), false);
  assertEqual(isValidMaskingPattern(''), false);
  assertEqual(isValidMaskingPattern('x'.repeat(201)), false);
  const settings = sanitizeMaskingSettings({
    customPatterns: [
      { pattern: '\\b\\d{16}\\b', label: ' Karta ' },
      { pattern: '\\b\\d{16}\\b', label: 'DUP' },
      { pattern: '[', label: 'ZLE' },
      { pattern: 'x'.repeat(201), label: 'DLUGI' },
    ],
  });
  assertEqual(settings.customPatterns.length, 1);
  assertEqual(settings.customPatterns[0].pattern, '\\b\\d{16}\\b');
  assertEqual(settings.customPatterns[0].label, 'KARTA');
  const many = sanitizeMaskingSettings({
    customPatterns: Array.from({ length: 25 }, (_, i) => ({ pattern: `X-${i}`, label: 'X' })),
  });
  assertEqual(many.customPatterns.length, MAX_CUSTOM_PATTERNS);
});

test('mask: settings key is stable and changes with settings', () => {
  const a = maskingSettingsKey({ ...MASKING_DEFAULTS, customPatterns: [{ pattern: '\\d+', label: 'X' }] });
  const b = maskingSettingsKey({ ...MASKING_DEFAULTS, customPatterns: [{ pattern: '\\d+', label: 'X' }] });
  assertEqual(a, b);
  assertTrue(a !== maskingSettingsKey({ ...MASKING_DEFAULTS, ips: true }));
});

test('mask: custom patterns get numbered placeholders and stay consistent', () => {
  const settings = {
    ...MASKING_DEFAULTS,
    secrets: false,
    tokens: false,
    emails: false,
    customPatterns: [{ pattern: '\\bK-\\d+\\b', label: 'KARTA' }],
  };
  const masker = createMasker(settings);
  assertEqual(masker.enabled, true);
  assertEqual(masker.mask('K-123 i K-123, K-456'), '[KARTA-1] i [KARTA-1], [KARTA-2]');
  assertEqual(masker.mask('K-123'), '[KARTA-1]');
  assertEqual(createMasker({ ...MASKING_DEFAULTS, enabled: false }).mask('password=x'), 'password=x');
  assertEqual(createMasker({ ...MASKING_DEFAULTS, secrets: false, tokens: false, emails: false }).mask('password=x'), 'password=x');
  const pl = createMasker(settings, 'pl');
  const en = createMasker(settings, 'en');
  assertTrue(pl.key !== en.key);
});
