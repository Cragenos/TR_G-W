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

test('mask: passwords are hidden with stable numbering', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  assertEqual(masker.mask('password=hunter2'), 'password=[HASŁO-1]');
  assertEqual(masker.mask('{"password":"hunter2","user":"root"}'), '{"password":"[HASŁO-1]","user":"root"}');
  assertEqual(masker.mask("passwd: 's3cret phrase'"), "passwd: '[HASŁO-2]'");
  assertEqual(masker.mask('password=[HASŁO-1]'), 'password=[HASŁO-1]');
  assertEqual(masker.mask('Cookie: session=abc; theme=dark'), 'Cookie: [HASŁO-3]');
  assertEqual(createMasker({ ...MASKING_DEFAULTS, secrets: false }).mask('password=hunter2'), 'password=hunter2');
});

test('mask: tokens, authorization headers and known key prefixes are hidden', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  assertEqual(masker.mask('Authorization: Bearer abc12345'), 'Authorization: Bearer [TOKEN-1]');
  assertEqual(masker.mask('api_key=sk-test12345678'), 'api_key=[TOKEN-2]');
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.signature123';
  assertEqual(masker.mask(`token=${jwt}`), 'token=[TOKEN-3]');
  assertEqual(masker.mask('sent Bearer abcdefgh123'), 'sent Bearer [TOKEN-4]');
  assertMatch(masker.mask('ghp_1234567890abcdefghij'), /^\[TOKEN-\d+\]$/);
  assertEqual(masker.mask('Authorization: Basic dXNlcjpwYXNz'), 'Authorization: Basic [TOKEN-6]');
  assertEqual(createMasker({ ...MASKING_DEFAULTS, tokens: false }).mask('api_key=sk-test12345678'), 'api_key=sk-test12345678');
});

test('mask: emails are numbered consistently and case-insensitively', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  assertEqual(masker.mask('Kontakt anna@example.com'), 'Kontakt [E-MAIL-1]');
  assertEqual(masker.mask('anna@example.com i bob@example.com'), '[E-MAIL-1] i [E-MAIL-2]');
  assertEqual(masker.mask('ANNA@EXAMPLE.COM'), '[E-MAIL-1]');
  assertEqual(createMasker({ ...MASKING_DEFAULTS, emails: false }).mask('anna@example.com'), 'anna@example.com');
});

test('mask: IPs are off by default and validate IPv4/IPv6 when enabled', () => {
  assertEqual(createMasker(MASKING_DEFAULTS).mask('from 10.0.0.5'), 'from 10.0.0.5');
  const masker = createMasker({ ...MASKING_DEFAULTS, ips: true });
  assertEqual(masker.mask('from 10.0.0.5'), 'from [IP-1]');
  assertEqual(masker.mask('from 10.0.0.5 and 10.0.0.6'), 'from [IP-1] and [IP-2]');
  assertEqual(masker.mask('version 999.1.2.3 date 2026.12.06 time 12:34:56'), 'version 999.1.2.3 date 2026.12.06 time 12:34:56');
  const ipv6 = createMasker({ ...MASKING_DEFAULTS, ips: true });
  assertEqual(ipv6.mask('host fe80::1 and 2001:db8::1'), 'host [IP-1] and [IP-2]');
  assertEqual(ipv6.mask('full 2001:0db8:0000:0000:0000:0000:0000:0001'), 'full [IP-3]');
});

test('mask: custom patterns take precedence over built-in categories', () => {
  const masker = createMasker({
    ...MASKING_DEFAULTS,
    customPatterns: [{ pattern: 'anna@example\\.com', label: 'KONTAKT' }],
  });
  assertEqual(masker.mask('anna@example.com'), '[KONTAKT-1]');
});

test('mask: default categories hide secrets and emails but leave IPs visible', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  assertEqual(
    masker.mask('password=hunter2 for anna@example.com from 10.0.0.5'),
    'password=[HASŁO-1] for [E-MAIL-1] from 10.0.0.5',
  );
});
