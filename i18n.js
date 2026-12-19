/**
 * UI translations (PL is the source language, EN is the translation).
 * Loaded as a classic script before app.js/ai.js in the browser and as a
 * module in Node.
 */
const I18N = {
  pl: {
    'app.title': 'Translator logów Graylog / Wazuh',
    'header.subtitle': 'Wklej surowy log - dostaniesz wyjaśnienie po ludzku.',
    'header.langTitle': 'Język wyjaśnień',
    'header.themeDark': 'Ciemny motyw',
    'header.themeLight': 'Jasny motyw',
    'header.themeToggle': 'Przełącz motyw jasny/ciemny',
    'input.placeholder': 'Wklej surowe logi (Wazuh, Graylog, syslog, dowolny tekst) albo przeciągnij plik tutaj...',
    'input.translate': 'Wyjaśnij',
    'input.translateTitle': 'Skrót: Ctrl+Enter',
    'input.loadFile': 'Wczytaj plik',
    'input.clear': 'Wyczyść',
    'input.fileLimit': 'Plik do 50 MB',
    'masking.enabled': 'ukrywaj dane wrażliwe w kartach, eksporcie i AI',
    'masking.secrets': 'hasła i sekretne pola',
    'masking.tokens': 'tokeny i klucze',
    'masking.emails': 'e-maile',
    'masking.ips': 'adresy IP',
    'masking.cards': 'numery kart płatniczych',
    'masking.hint': 'Wyszukiwarka nadal działa na oryginalnym logu - możesz szukać po ukrytym IP lub e-mailu. Placeholdery są numerowane, np. [IP-1], więc widać powtórzenia tej samej wartości.',
    'masking.customPatterns': 'Własne wzorce',
    'masking.patternPlaceholder': 'Wzorzec (regex), np. \\b\\d{16}\\b',
    'masking.patternAria': 'Wzorzec (regex)',
    'masking.labelPlaceholder': 'Etykieta, np. KARTA',
    'masking.labelAria': 'Etykieta wzorca',
    'masking.addPattern': 'Dodaj wzorzec',
    'masking.privacy': 'Maskowanie jest filtrem best-effort - przed udostępnieniem raportu sprawdź, czy nic wrażliwego nie zostało. Ustawienia zapisują się w tej przeglądarce; treść logów nie.',
    'masking.summaryDisabled': 'Maskowanie danych wrażliwych (wyłączone)',
    'masking.summaryEnabled': 'Maskowanie danych wrażliwych (włączone: {list})',
    'masking.summaryNoCategories': 'Maskowanie danych wrażliwych (włączone, brak kategorii)',
    'masking.catSecrets': 'hasła',
    'masking.catTokens': 'tokeny',
    'masking.catEmails': 'e-maile',
    'masking.catIps': 'adresy IP',
    'masking.catCards': 'numery kart',
    'input.largeNote': 'Duży log ({size}, {lines}) - treść ukryta w polu tekstowym, żeby przeglądarka nie zwalniała. Kliknij „Wyczyść”, żeby wczytać inny log.',
    'search.queryTitle': 'Wiele słów = wszystkie muszą pasować. "fraza" = dokładny fragment. -słowo = wyklucz. pole:wartość = szukaj w polu. /wzorzec/ lub re:wzorzec = wyrażenie regularne.',
    'test.greeting': 'Cześć {name}!',
  },
  en: {
    'app.title': 'Graylog / Wazuh log translator',
    'header.subtitle': 'Paste a raw log - you will get an explanation in plain language.',
    'header.langTitle': 'Explanation language',
    'header.themeDark': 'Dark theme',
    'header.themeLight': 'Light theme',
    'header.themeToggle': 'Toggle light/dark theme',
    'input.placeholder': 'Paste raw logs (Wazuh, Graylog, syslog, any text) or drop a file here...',
    'input.translate': 'Explain',
    'input.translateTitle': 'Shortcut: Ctrl+Enter',
    'input.loadFile': 'Load file',
    'input.clear': 'Clear',
    'input.fileLimit': 'File up to 50 MB',
    'masking.enabled': 'hide sensitive data in cards, exports and AI',
    'masking.secrets': 'passwords and secret fields',
    'masking.tokens': 'tokens and keys',
    'masking.emails': 'e-mails',
    'masking.ips': 'IP addresses',
    'masking.cards': 'payment card numbers',
    'masking.hint': 'Search still works on the original log - you can search for a hidden IP or e-mail. Placeholders are numbered, e.g. [IP-1], so repeats of the same value are visible.',
    'masking.customPatterns': 'Custom patterns',
    'masking.patternPlaceholder': 'Pattern (regex), e.g. \\b\\d{16}\\b',
    'masking.patternAria': 'Pattern (regex)',
    'masking.labelPlaceholder': 'Label, e.g. CARD',
    'masking.labelAria': 'Pattern label',
    'masking.addPattern': 'Add pattern',
    'masking.privacy': 'Masking is a best-effort filter - check that nothing sensitive is left before sharing a report. Settings are saved in this browser; log content is not.',
    'masking.summaryDisabled': 'Sensitive data masking (disabled)',
    'masking.summaryEnabled': 'Sensitive data masking (enabled: {list})',
    'masking.summaryNoCategories': 'Sensitive data masking (enabled, no categories)',
    'masking.catSecrets': 'passwords',
    'masking.catTokens': 'tokens',
    'masking.catEmails': 'e-mails',
    'masking.catIps': 'IP addresses',
    'masking.catCards': 'payment cards',
    'input.largeNote': 'Large log ({size}, {lines}) - content hidden in the text field so the browser stays fast. Click "Clear" to load another log.',
    'search.queryTitle': 'Multiple words = all must match. "phrase" = exact fragment. -word = exclude. field:value = search a field. /pattern/ or re:pattern = regular expression.',
    'test.greeting': 'Hello {name}!',
  },
};

const I18N_FALLBACK_LANG = 'pl';

/**
 * Translate a key, interpolating `{name}` placeholders.
 * Unknown keys fall back to Polish, then to the key itself.
 * @param {string} key
 * @param {'pl'|'en'} [lang]
 * @param {object} [params]
 * @returns {string}
 */
function t(key, lang = I18N_FALLBACK_LANG, params = {}) {
  const dict = I18N[lang] || I18N[I18N_FALLBACK_LANG];
  let text = dict[key];
  if (text === undefined) text = I18N[I18N_FALLBACK_LANG][key];
  if (text === undefined) text = key;
  return String(text).replace(/\{(\w+)\}/g, (match, name) => (
    params[name] !== undefined ? String(params[name]) : match
  ));
}

/**
 * Plural form for a count. `forms` is keyed by language:
 *   { pl: { one, few, many }, en: { one, other } }
 * Unknown languages use the Polish forms.
 * @param {string} lang
 * @param {number} n
 * @param {object} forms
 * @returns {string}
 */
function plural(lang, n, forms = {}) {
  const count = Number(n) || 0;
  if (lang === 'en') {
    const en = forms.en || {};
    if (count === 1) return en.one ?? forms.pl?.one ?? '';
    return en.other ?? en.many ?? forms.pl?.many ?? '';
  }
  const pl = forms.pl || {};
  if (count === 1) return pl.one ?? '';
  const mod10 = count % 10;
  const mod100 = count % 100;
  if (mod10 >= 2 && mod10 <= 4 && !(mod100 >= 12 && mod100 <= 14)) return pl.few ?? pl.many ?? '';
  return pl.many ?? '';
}

/**
 * Replace static UI texts and attributes for the chosen language.
 * Elements must be annotated with data-i18n (text) or
 * data-i18n-placeholder / -title / -aria-label (attributes).
 * @param {'pl'|'en'} lang
 * @param {Document|object} [root]
 */
function applyStaticTranslations(lang, root) {
  const scope = root || (typeof document !== 'undefined' ? document : null);
  if (!scope || typeof scope.querySelectorAll !== 'function') return;
  const targets = [
    ['[data-i18n]', (el) => { el.textContent = t(el.getAttribute('data-i18n'), lang); }],
    ['[data-i18n-placeholder]', (el) => { el.setAttribute('placeholder', t(el.getAttribute('data-i18n-placeholder'), lang)); }],
    ['[data-i18n-title]', (el) => { el.setAttribute('title', t(el.getAttribute('data-i18n-title'), lang)); }],
    ['[data-i18n-aria-label]', (el) => { el.setAttribute('aria-label', t(el.getAttribute('data-i18n-aria-label'), lang)); }],
  ];
  for (const [selector, apply] of targets) {
    for (const el of scope.querySelectorAll(selector)) apply(el);
  }
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { I18N, t, plural, applyStaticTranslations };
}
