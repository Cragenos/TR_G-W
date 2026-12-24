const { test, assertEqual, assertDeepEqual, assertTrue, assertMatch } = require('./assert.js');
const {
  MASKING_DEFAULTS,
  MASKING_SETTINGS_KEY,
  MAX_CUSTOM_PATTERNS,
  sanitizeMaskingSettings,
  maskingSettingsKey,
  isValidMaskingPattern,
  hasNestedQuantifiers,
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
    cards: false,
    pesel: false,
    iban: false,
    customPatterns: [],
  });
  assertDeepEqual(sanitizeMaskingSettings(null), MASKING_DEFAULTS);
  assertEqual(sanitizeMaskingSettings({ enabled: false }).enabled, false);
  assertEqual(sanitizeMaskingSettings({ ips: true }).ips, true);
  assertEqual(sanitizeMaskingSettings({ customPatterns: 'x' }).customPatterns.length, 0);
});

test('mask: sanitized settings keep only the documented whitelist', () => {
  const sanitized = sanitizeMaskingSettings({
    enabled: 0,
    secrets: 'yes',
    tokens: null,
    emails: false,
    ips: 1,
    cards: 0,
    pesel: true,
    iban: false,
    customPatterns: [{ pattern: '\\bX-\\d+\\b', label: 'X', extra: 'drop' }],
    apiKey: 'sk-test-should-not-be-stored',
    password: 'secret-should-not-be-stored',
    rawLog: 'line with log content',
  });
  assertDeepEqual(Object.keys(sanitized), [
    'enabled', 'secrets', 'tokens', 'emails', 'ips', 'cards', 'pesel', 'iban', 'customPatterns',
  ]);
  assertEqual(sanitized.enabled, false);
  assertEqual(sanitized.secrets, true);
  assertEqual(sanitized.tokens, true);
  assertEqual(sanitized.emails, false);
  assertEqual(sanitized.ips, true);
  assertEqual(sanitized.cards, false);
  assertEqual(sanitized.pesel, true);
  assertEqual(sanitized.iban, false);
  assertDeepEqual(sanitized.customPatterns, [{ pattern: '\\bX-\\d+\\b', label: 'X' }]);
  assertEqual('apiKey' in sanitized, false);
  assertEqual('password' in sanitized, false);
  assertEqual('rawLog' in sanitized, false);
  // Extra fields do not affect the persisted settings key either.
  assertEqual(
    maskingSettingsKey({ ...MASKING_DEFAULTS, apiKey: 'sk-test' }),
    maskingSettingsKey(MASKING_DEFAULTS),
  );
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

test('mask: card numbers are off by default and masked with stable numbering when enabled', () => {
  assertEqual(createMasker(MASKING_DEFAULTS).mask('card 4111 1111 1111 1111'), 'card 4111 1111 1111 1111');
  const masker = createMasker({ ...MASKING_DEFAULTS, cards: true });
  assertEqual(masker.mask('card 4111 1111 1111 1111'), 'card [KARTY-1]');
  assertEqual(masker.mask('again 4111111111111111 and 5500-0000-0000-0004'), 'again [KARTY-1] and [KARTY-2]');
  assertEqual(createMasker({ ...MASKING_DEFAULTS, cards: true }, 'en').mask('card 4111 1111 1111 1111'), 'card [CARDS-1]');
});

test('mask: card masking skips digit runs that fail the Luhn check', () => {
  const masker = createMasker({ ...MASKING_DEFAULTS, cards: true });
  assertEqual(masker.mask('id 1234 5678 9012 3456'), 'id 1234 5678 9012 3456');
  assertEqual(masker.mask('epoch 1700000000000000000'), 'epoch 1700000000000000000');
});

test('mask: patterns with nested repetitions are rejected as unsafe', () => {
  assertEqual(hasNestedQuantifiers('(a+)+'), true);
  assertEqual(hasNestedQuantifiers('(\\d+)*'), true);
  assertEqual(hasNestedQuantifiers('((ab)*)+'), true);
  assertEqual(hasNestedQuantifiers('(a{2,})*'), true);
  assertEqual(hasNestedQuantifiers('(https?://)+'), false);
  // Overlapping alternation under an unbounded quantifier is exponential too.
  assertEqual(hasNestedQuantifiers('(a|a)*'), true);
  assertEqual(hasNestedQuantifiers('(foo|foobar)+'), true);
  assertEqual(hasNestedQuantifiers('(failed|accepted)\\s+password'), false);
  assertEqual(hasNestedQuantifiers('(GET|POST) /x'), false);
  assertEqual(hasNestedQuantifiers('\\b\\d{16}\\b'), false);
  assertEqual(hasNestedQuantifiers('[a+]+'), false);
  assertEqual(hasNestedQuantifiers('\\(a+\\)+'), false);
  assertEqual(isValidMaskingPattern('(a+)+'), false);
  assertEqual(isValidMaskingPattern('(https?://)+'), true);
});

test('mask: PESEL is masked only when enabled and the checksum is valid', () => {
  assertEqual(createMasker(MASKING_DEFAULTS).mask('pesel 44051401359'), 'pesel 44051401359');
  const masker = createMasker({ ...MASKING_DEFAULTS, pesel: true });
  assertEqual(masker.mask('pesel 44051401359'), 'pesel [PESEL-1]');
  assertEqual(masker.mask('again 44051401359'), 'again [PESEL-1]');
  assertEqual(masker.mask('wrong 12345678901'), 'wrong 12345678901');
});

test('mask: IBAN is masked only when enabled and valid, sharing one placeholder', () => {
  assertEqual(createMasker(MASKING_DEFAULTS).mask('PL61 1090 1014 0000 0712 1981 2874'), 'PL61 1090 1014 0000 0712 1981 2874');
  const masker = createMasker({ ...MASKING_DEFAULTS, iban: true });
  assertEqual(masker.mask('konto PL61 1090 1014 0000 0712 1981 2874'), 'konto [IBAN-1]');
  assertEqual(masker.mask('bez spacji PL61109010140000071219812874'), 'bez spacji [IBAN-1]');
  assertEqual(masker.mask('zly PL00 0000 0000 0000 0000 0000 0000'), 'zly PL00 0000 0000 0000 0000 0000 0000');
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

test('mask: KV values stay wholly masked when inner patterns match', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  assertEqual(masker.mask('password=sk-12345678.abc'), 'password=[HASŁO-1]');
  assertEqual(masker.mask('password=Secr3t]Pass'), 'password=[HASŁO-2]');
  assertEqual(masker.mask('password=P@ss}word'), 'password=[HASŁO-3]');
  assertEqual(masker.mask('password=abc}'), 'password=' + '[HASŁO-4]' + '}');
  const custom = createMasker({
    ...MASKING_DEFAULTS,
    customPatterns: [{ pattern: '\\d{4}', label: 'NUMER' }],
  });
  assertEqual(custom.mask('password=abc1234def'), 'password=[HASŁO-1]');
  const exact = createMasker({
    ...MASKING_DEFAULTS,
    customPatterns: [{ pattern: 'K-\\d+', label: 'KARTA' }],
  });
  assertEqual(exact.mask('password=K-1234'), 'password=[KARTA-1]');
});

test('mask: custom pattern inside an email does not expose the rest of the address', () => {
  const masker = createMasker({
    ...MASKING_DEFAULTS,
    customPatterns: [{ pattern: '\\bexample\\b', label: 'DOM' }],
  });
  assertEqual(masker.mask('Kontakt anna@example.com'), 'Kontakt [E-MAIL-1]');
});

test('mask: emails with dotted local parts are masked entirely', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  assertEqual(masker.mask('first.last@example.com'), '[E-MAIL-1]');
  assertEqual(masker.mask('a.b@c.pl'), '[E-MAIL-2]');
  assertEqual(masker.mask('anna.smith+tag@sub.example.co.uk'), '[E-MAIL-3]');
  assertEqual(masker.mask('.anna@example.com'), '[E-MAIL-4]');
  const overlapping = createMasker({
    ...MASKING_DEFAULTS,
    customPatterns: [{ pattern: '\\bexample\\b', label: 'DOM' }],
  });
  assertEqual(overlapping.mask('Kontakt first.last@example.com'), 'Kontakt [E-MAIL-1]');
  assertEqual(overlapping.mask('Kontakt anna.smith+tag@sub.example.co.uk'), 'Kontakt [E-MAIL-2]');
});

test('mask: unquoted KV values with closing bracket runs stay wholly masked', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  assertEqual(masker.mask('password=abc]]def'), 'password=[HASŁO-1]');
  assertEqual(masker.mask('password=]]abc'), 'password=[HASŁO-2]');
  assertEqual(masker.mask('password=abc}}def'), 'password=[HASŁO-3]');
  assertEqual(masker.mask('password=abc}}'), 'password=[HASŁO-4]}}');
  assertEqual(masker.mask('token=abc}}def'), 'token=[TOKEN-1]');
});

test('mask: unterminated quoted secrets consume the rest of the line', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  assertEqual(masker.mask('{"password":"my secret'), '{"password":"[HASŁO-1]');
  assertEqual(masker.mask("password='top secret stuff"), "password='[HASŁO-2]");
  assertEqual(masker.mask('token="abc def ghi'), 'token="[TOKEN-1]');
  assertEqual(masker.mask("secret='it''s still hidden"), "secret='[HASŁO-3]");
});

test('mask: compound key names ending with sensitive words are masked', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  assertEqual(masker.mask('db_password=abc123'), 'db_password=[HASŁO-1]');
  assertEqual(masker.mask('openai_api_key=key456'), 'openai_api_key=[TOKEN-1]');
  assertEqual(masker.mask('secret_key=sec789'), 'secret_key=[HASŁO-2]');
  assertEqual(masker.mask('my_token=tok000'), 'my_token=[TOKEN-2]');
  assertEqual(masker.mask('x-api-key: xyz111'), 'x-api-key: [TOKEN-3]');
  assertEqual(masker.mask('userPassword=camel1'), 'userPassword=[HASŁO-3]');
  assertEqual(masker.mask('dbPassword=camel2'), 'dbPassword=[HASŁO-4]');
  assertEqual(masker.mask('myToken=camel3'), 'myToken=[TOKEN-4]');
});

test('mask: IPv6 handles embedded IPv4, brackets and zones', () => {
  const masker = createMasker({ ...MASKING_DEFAULTS, ips: true });
  assertEqual(
    masker.mask('::ffff:192.168.1.1 [2001:db8::1]:443 fe80::1%eth0'),
    '[IP-1] [IP-2]:443 [IP-3]',
  );
  assertEqual(masker.mask('http://[2001:db8::1]:8080/'), 'http://[IP-2]:8080/');
  assertEqual(masker.mask('from [10.0.0.5]:80'), 'from [IP-4]:80');
  assertEqual(masker.mask('time 12:34:56 version 999.1.2.3'), 'time 12:34:56 version 999.1.2.3');
});

test('mask: custom patterns do not split standalone tokens, PEM blocks or IPs', () => {
  const custom = createMasker({
    ...MASKING_DEFAULTS,
    ips: true,
    customPatterns: [{ pattern: '\\d+', label: 'NUM' }],
  });
  assertEqual(custom.mask('klucz sk-12345678abcd'), 'klucz [TOKEN-1]');
  assertEqual(custom.mask('from 10.0.0.5'), 'from [IP-1]');
  const pem = createMasker({
    ...MASKING_DEFAULTS,
    customPatterns: [{ pattern: 'abc', label: 'X' }],
  });
  assertEqual(
    pem.mask('-----BEGIN RSA PRIVATE KEY-----\nabc123\n-----END RSA PRIVATE KEY-----'),
    '[HASŁO-1]',
  );
});

test('mask: escaped quotes inside quoted secrets do not leak the suffix', () => {
  const masker = createMasker(MASKING_DEFAULTS);
  assertEqual(
    masker.mask('{"password":"pa\\"ss","user":"root"}'),
    '{"password":"[HASŁO-1]","user":"root"}',
  );
  assertEqual(masker.mask("password='it''s'"), "password='[HASŁO-2]'");
  assertEqual(masker.mask("password='a\\'b'"), "password='[HASŁO-3]'");
  assertEqual(masker.mask('{"api_key":"ab\\"cd"}'), '{"api_key":"[TOKEN-1]"}');
});

test('mask: existing placeholders are not remasked by custom patterns', () => {
  const masker = createMasker({
    ...MASKING_DEFAULTS,
    customPatterns: [{ pattern: '\\d+', label: 'NUM' }],
  });
  assertEqual(masker.mask('password=[HASŁO-1] i [E-MAIL-2]'), 'password=[HASŁO-1] i [E-MAIL-2]');
});
