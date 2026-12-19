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
    'search.placeholder': 'Szukaj: słowa, "fraza", -wyklucz, host:web-01',
    'search.onlyImportant': 'tylko ważne',
    'search.group': 'grupuj powtórzenia',
    'search.sortTitle': 'Sortowanie',
    'search.sortOriginal': 'Kolejność w logu',
    'search.sortSeverity': 'Najpoważniejsze najpierw',
    'search.sortNewest': 'Najnowsze najpierw',
    'search.timeTitle': 'Pokaż tylko zdarzenia z wybranego zakresu czasu (czas lokalny)',
    'search.timeFrom': 'od',
    'search.timeTo': 'do',
    'search.timeClear': 'Wyczyść zakres',
    'search.hint1': 'Wiele słów = wszystkie muszą pasować.',
    'search.exPhrase': '"fraza"',
    'search.exExclude': '-słowo',
    'search.exField': 'pole:wartość',
    'search.exRegex': '/wzorzec/',
    'search.exRe': 're:wzorzec',
    'search.hint2': '= dokładny fragment,',
    'search.hint3': '= wyklucz,',
    'search.hint4': '= szukaj w polu (host, user, ip, process, source, severity, rule, message, raw, time, level),',
    'search.hint5': 'lub',
    'search.hint6': '= wyrażenie regularne.',
    'search.errorPrefix': 'Błąd w wyszukiwaniu: {errors}',
    'search.errorUnclosedQuote': 'brak zamykającego cudzysłowu',
    'search.errorBadRegex': 'niepoprawny wzorzec wyrażenia regularnego',
    'search.errorUnknownFlag': 'nieznana flaga',
    'incidents.successHeadline': 'Możliwy udany atak z {ip}',
    'incidents.successDetail': 'Najpierw było {count} nieudanych prób logowania z adresu {ip}, potem udane logowanie. Sprawdź, czy to nie intruz.',
    'incidents.bruteHeadline': 'Możliwy brute force z {ip}',
    'incidents.bruteDetailWindowed': '{count} nieudanych prób logowania z jednego adresu w krótkim czasie - ktoś może zgadywać hasła.',
    'incidents.bruteDetail': '{count} nieudanych prób logowania z jednego adresu - ktoś może zgadywać hasła.',
    'stats.timeTitle': 'Zdarzenia w czasie (czas lokalny)',
    'stats.hostsTitle': 'Najaktywniejsze hosty',
    'input.largeNote': 'Duży log ({size}, {lines}) - treść ukryta w polu tekstowym, żeby przeglądarka nie zwalniała. Kliknij „Wyczyść”, żeby wczytać inny log.',
    'ai.settings': 'Ustawienia AI (opcjonalne)',
    'ai.enable': 'włącz AI',
    'ai.provider': 'Dostawca',
    'ai.endpoint': 'Endpoint',
    'ai.model': 'Model',
    'ai.key': 'Klucz API',
    'ai.keyPlaceholder': 'klucz API (opcjonalnie)',
    'ai.privacy': 'Po włączeniu AI wybrane linie logów zostaną wysłane do wskazanego modelu. Gdy maskowanie jest włączone, do modelu trafiają placeholdery zamiast haseł, tokenów i e-maili. Gdy maskowanie jest wyłączone, nie wysyłaj logów z danymi wrażliwymi, jeśli nie ufasz endpointowi.',
    'ai.explain': 'Wyjaśnij przez AI',
    'ai.answerPrefix': 'Wyjaśnienie AI: ',
    'ai.summary': 'Podsumuj całość przez AI',
    'ai.summaryRunning': 'Liczę...',
    'ai.summaryCancelled': 'Anulowano podsumowanie.',
    'common.cancel': 'Anuluj',
    'results.more': 'Pokaż więcej ({count})',
    'ai.errorPrefix': 'AI nie odpowiedziało: {message}',
    'ai.error.timeout': 'Model nie odpowiedział na czas - spróbuj ponownie lub wybierz szybszy model',
    'ai.error.cancelled': 'Anulowano zapytanie do AI',
    'ai.error.connect': 'Nie udało się połączyć z modelem - sprawdź adres endpointu i czy model działa',
    'ai.error.http': 'Model odpowiedział błędem (HTTP {status})',
    'ai.error.badJson': 'Model zwrócił odpowiedź, której nie umiem odczytać (to nie JSON) - sprawdź adres endpointu',
    'ai.error.empty': 'Model zwrócił pustą odpowiedź',
    'ai.confirm': 'To wyśle skrót pogrupowanych zdarzeń (nagłówki i pierwsze linie logów) do wskazanego modelu AI. {masking} Kontynuować?',
    'ai.confirmMasked': 'Dane wrażliwe są maskowane przed wysłaniem.',
    'ai.confirmUnmasked': 'Dane nie są maskowane.',
    'api.importTitle': 'Import z Graylog / Wazuh API',
    'api.source': 'Źródło',
    'api.sourceWazuh': 'Wazuh indexer',
    'api.address': 'Adres',
    'api.user': 'Użytkownik',
    'api.pass': 'Hasło',
    'api.range': 'Zakres czasu',
    'api.range15m': 'Ostatnie 15 minut',
    'api.range1h': 'Ostatnia godzina',
    'api.range6h': 'Ostatnie 6 godzin',
    'api.range24h': 'Ostatnie 24 godziny',
    'api.range7d': 'Ostatnie 7 dni',
    'api.range30d': 'Ostatnie 30 dni',
    'api.rangeCustom': 'Zakres własny...',
    'api.from': 'Od',
    'api.to': 'Do',
    'api.limit': 'Limit',
    'api.httpWarning': 'Uwaga: adres używa http://, więc hasło i logi są przesyłane jawnym tekstem. W sieci używaj https:// - http:// na localhost jest w porządku.',
    'api.fetch': 'Pobierz logi',
    'api.cancel': 'Anuluj',
    'api.privacy': 'Pobieranie idzie partiami (po 500), aż zbierze się wybrany limit lub skończą się logi. Każda strona ma limit 30 s. Dane logowania nie są nigdzie zapisywane. Jeśli serwer nie zezwala na połączenia z przeglądarki (CORS), dostaniesz czytelny błąd.',
    'api.needAddress': 'Podaj adres serwera.',
    'api.fetching': 'Pobieram...',
    'api.fetchingProgress': 'Pobieram... {loaded}/{max}',
    'api.noLogs': 'Serwer nie zwrócił żadnych logów w wybranym zakresie.',
    'api.fetched': 'Pobrano {lines}{pages}.{limit}',
    'api.pageInfo': ' ({pages} {pagesWord})',
    'api.limitReached': ' Osiągnięto limit - zwiększ limit, aby pobrać więcej.',
    'api.cancelled': 'Anulowano pobieranie.',
    'api.corsSuffix': ' Jeśli to błąd sieci, serwer może nie zezwalać na połączenia z przeglądarki (CORS).',
    'api.fetchFailed': 'Nie udało się pobrać: {message}.{suffix}',
    'api.rangeMissing': 'Wybierz zakres własny: podaj datę i godzinę „od” oraz „do”',
    'api.rangeInvalid': 'Podaj poprawny zakres czasu (od i do)',
    'api.rangeOrder': 'Data „od” musi być wcześniejsza niż „do”',
    'api.serverTimeout': 'serwer nie odpowiedział w ciągu {seconds} s',
    'api.serverHttpError': 'serwer odpowiedział błędem HTTP {status}',
    'api.serverBadJson': 'serwer zwrócił odpowiedź, której nie umiem odczytać (to nie JSON)',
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
    'search.placeholder': 'Search: words, "phrase", -exclude, host:web-01',
    'search.onlyImportant': 'only important',
    'search.group': 'group repeats',
    'search.sortTitle': 'Sorting',
    'search.sortOriginal': 'Log order',
    'search.sortSeverity': 'Most severe first',
    'search.sortNewest': 'Newest first',
    'search.timeTitle': 'Show only events from the chosen time range (local time)',
    'search.timeFrom': 'from',
    'search.timeTo': 'to',
    'search.timeClear': 'Clear range',
    'search.hint1': 'Multiple words = all must match.',
    'search.exPhrase': '"phrase"',
    'search.exExclude': '-word',
    'search.exField': 'field:value',
    'search.exRegex': '/pattern/',
    'search.exRe': 're:pattern',
    'search.hint2': '= exact fragment,',
    'search.hint3': '= exclude,',
    'search.hint4': '= search a field (host, user, ip, process, source, severity, rule, message, raw, time, level),',
    'search.hint5': 'or',
    'search.hint6': '= regular expression.',
    'search.errorPrefix': 'Search error: {errors}',
    'search.errorUnclosedQuote': 'unclosed quote',
    'search.errorBadRegex': 'invalid regular expression pattern',
    'search.errorUnknownFlag': 'unknown flag',
    'incidents.successHeadline': 'Possible successful attack from {ip}',
    'incidents.successDetail': 'There were {count} failed logins from {ip} first, then a successful login. Check whether this was an intruder.',
    'incidents.bruteHeadline': 'Possible brute force from {ip}',
    'incidents.bruteDetailWindowed': '{count} failed logins from one address in a short time - someone may be guessing passwords.',
    'incidents.bruteDetail': '{count} failed logins from one address - someone may be guessing passwords.',
    'stats.timeTitle': 'Events over time (local time)',
    'stats.hostsTitle': 'Busiest hosts',
    'input.largeNote': 'Large log ({size}, {lines}) - content hidden in the text field so the browser stays fast. Click "Clear" to load another log.',
    'ai.settings': 'AI settings (optional)',
    'ai.enable': 'enable AI',
    'ai.provider': 'Provider',
    'ai.endpoint': 'Endpoint',
    'ai.model': 'Model',
    'ai.key': 'API key',
    'ai.keyPlaceholder': 'API key (optional)',
    'ai.privacy': 'When AI is enabled, the selected log lines are sent to the chosen model. With masking on, placeholders are sent instead of passwords, tokens and e-mails. With masking off, do not send logs with sensitive data unless you trust the endpoint.',
    'ai.explain': 'Explain with AI',
    'ai.answerPrefix': 'AI explanation: ',
    'ai.summary': 'Summarize the whole file with AI',
    'ai.summaryRunning': 'Working...',
    'ai.summaryCancelled': 'Summary cancelled.',
    'common.cancel': 'Cancel',
    'results.more': 'Show more ({count})',
    'ai.errorPrefix': 'AI did not answer: {message}',
    'ai.error.timeout': 'The model did not answer in time - try again or pick a faster model',
    'ai.error.cancelled': 'AI request cancelled',
    'ai.error.connect': 'Could not reach the model - check the endpoint address and whether the model is running',
    'ai.error.http': 'The model responded with an error (HTTP {status})',
    'ai.error.badJson': 'The model returned a response I cannot read (not JSON) - check the endpoint address',
    'ai.error.empty': 'The model returned an empty response',
    'ai.confirm': 'This sends a digest of grouped events (headlines and first log lines) to the chosen AI model. {masking} Continue?',
    'ai.confirmMasked': 'Sensitive data is masked before sending.',
    'ai.confirmUnmasked': 'Data is not masked.',
    'api.importTitle': 'Import from Graylog / Wazuh API',
    'api.source': 'Source',
    'api.sourceWazuh': 'Wazuh indexer',
    'api.address': 'Address',
    'api.user': 'User',
    'api.pass': 'Password',
    'api.range': 'Time range',
    'api.range15m': 'Last 15 minutes',
    'api.range1h': 'Last hour',
    'api.range6h': 'Last 6 hours',
    'api.range24h': 'Last 24 hours',
    'api.range7d': 'Last 7 days',
    'api.range30d': 'Last 30 days',
    'api.rangeCustom': 'Custom range...',
    'api.from': 'From',
    'api.to': 'To',
    'api.limit': 'Limit',
    'api.httpWarning': 'Warning: the address uses http://, so the password and logs travel in plain text. Use https:// on a network - http:// on localhost is fine.',
    'api.fetch': 'Fetch logs',
    'api.cancel': 'Cancel',
    'api.privacy': 'Logs are fetched in pages (500 each) until the chosen limit or the end of the logs. Each page has a 30 s limit. Credentials are never stored. If the server does not allow browser connections (CORS), you get a readable error.',
    'api.needAddress': 'Enter the server address.',
    'api.fetching': 'Fetching...',
    'api.fetchingProgress': 'Fetching... {loaded}/{max}',
    'api.noLogs': 'The server returned no logs in the chosen range.',
    'api.fetched': 'Fetched {lines}{pages}.{limit}',
    'api.pageInfo': ' ({pages} {pagesWord})',
    'api.limitReached': ' Limit reached - raise the limit to fetch more.',
    'api.cancelled': 'Fetching cancelled.',
    'api.corsSuffix': ' If this is a network error, the server may not allow browser connections (CORS).',
    'api.fetchFailed': 'Could not fetch: {message}.{suffix}',
    'api.rangeMissing': 'Choose the custom range: provide both the "from" and "to" date and time',
    'api.rangeInvalid': 'Provide a valid time range (from and to)',
    'api.rangeOrder': 'The "from" date must be earlier than "to"',
    'api.serverTimeout': 'the server did not respond within {seconds} s',
    'api.serverHttpError': 'the server responded with HTTP error {status}',
    'api.serverBadJson': 'the server returned a response I cannot read (not JSON)',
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
