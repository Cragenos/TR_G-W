const fs = require('fs');
const path = require('path');
const { test, assertEqual, assertDeepEqual, assertTrue } = require('./assert.js');
const { I18N, t, plural, applyStaticTranslations } = require('../i18n.js');

function fakeElement(attributes) {
  const attrs = { ...attributes };
  return {
    textContent: '',
    getAttribute: (name) => (name in attrs ? attrs[name] : null),
    setAttribute: (name, value) => { attrs[name] = value; },
    read: (name) => attrs[name],
  };
}

function fakeRoot(map) {
  return { querySelectorAll: (selector) => map[selector] || [] };
}

test('i18n: every key exists in both languages with a non-empty value', () => {
  const pl = Object.keys(I18N.pl).sort();
  const en = Object.keys(I18N.en).sort();
  assertDeepEqual(en, pl);
  for (const lang of ['pl', 'en']) {
    for (const [key, value] of Object.entries(I18N[lang])) {
      assertTrue(typeof value === 'string' && value.trim().length > 0, `${lang}:${key}`);
    }
  }
});

test('i18n: t interpolates params and falls back to Polish', () => {
  assertEqual(t('test.greeting', 'en', { name: 'Ala' }), 'Hello Ala!');
  assertEqual(t('test.greeting', 'pl', { name: 'Ala' }), 'Cześć Ala!');
  assertEqual(t('test.greeting', 'de', { name: 'Ala' }), 'Cześć Ala!');
  assertEqual(t('missing.key.everywhere', 'en'), 'missing.key.everywhere');
});

test('i18n: plural picks Polish and English forms', () => {
  const forms = {
    pl: { one: 'zdarzenie', few: 'zdarzenia', many: 'zdarzeń' },
    en: { one: 'event', other: 'events' },
  };
  assertEqual(plural('pl', 1, forms), 'zdarzenie');
  assertEqual(plural('pl', 3, forms), 'zdarzenia');
  assertEqual(plural('pl', 12, forms), 'zdarzeń');
  assertEqual(plural('pl', 22, forms), 'zdarzenia');
  assertEqual(plural('pl', 5, forms), 'zdarzeń');
  assertEqual(plural('en', 1, forms), 'event');
  assertEqual(plural('en', 0, forms), 'events');
  assertEqual(plural('en', 3, forms), 'events');
  assertEqual(plural('de', 3, forms), 'zdarzenia');
});

test('i18n: applyStaticTranslations swaps text and attributes on a root', () => {
  const text = fakeElement({ 'data-i18n': 'app.title' });
  const input = fakeElement({ 'data-i18n-placeholder': 'input.placeholder', placeholder: 'PL' });
  const titled = fakeElement({ 'data-i18n-title': 'search.queryTitle', title: 'PL' });
  const labelled = fakeElement({ 'data-i18n-aria-label': 'header.themeToggle', 'aria-label': 'PL' });
  applyStaticTranslations('en', fakeRoot({
    '[data-i18n]': [text],
    '[data-i18n-placeholder]': [input],
    '[data-i18n-title]': [titled],
    '[data-i18n-aria-label]': [labelled],
  }));
  assertEqual(text.textContent, I18N.en['app.title']);
  assertEqual(input.read('placeholder'), I18N.en['input.placeholder']);
  assertEqual(titled.read('title'), I18N.en['search.queryTitle']);
  assertEqual(labelled.read('aria-label'), I18N.en['header.themeToggle']);
});

test('i18n: every data-i18n key used in index.html exists in the dictionary', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  const used = [...html.matchAll(/data-i18n(?:-[a-z-]+)?="([^"]+)"/g)].map((m) => m[1]);
  for (const key of used) assertTrue(I18N.pl[key] !== undefined, key);
});
