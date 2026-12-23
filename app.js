const RENDER_BATCH = 100;
// User regexes run on the main thread: cap the text they see so one huge line
// cannot turn a slow pattern into a frozen tab.
const MAX_REGEX_INPUT = 100000;

const parsePlainLineFn = (typeof module !== 'undefined' && module.exports)
  ? require('./parser.js').parsePlainLine
  : parsePlainLine;

const severityLabels = (typeof module !== 'undefined' && module.exports)
  ? require('./rules.js').SEVERITY_LABELS
  : SEVERITY_LABELS;

const severityLabelsEn = (typeof module !== 'undefined' && module.exports)
  ? require('./rules.js').SEVERITY_LABELS_EN
  : SEVERITY_LABELS_EN;

const maskApi = (typeof module !== 'undefined' && module.exports)
  ? require('./mask.js')
  : {
      MASKING_DEFAULTS,
      MASKING_SETTINGS_KEY,
      MAX_CUSTOM_PATTERNS,
      sanitizeMaskingSettings,
      maskingSettingsKey,
      isValidMaskingPattern,
      hasNestedQuantifiers,
      createMasker,
    };

// In the browser t/plural/applyStaticTranslations are globals from i18n.js
// (loaded first); in Node they come from require. A namespace avoids
// redeclaring those global names here.
const i18n = (typeof module !== 'undefined' && module.exports)
  ? require('./i18n.js')
  : { t, plural, applyStaticTranslations };

// Social-engineering audit (soceng.js is loaded before app.js in the browser).
const soceng = (typeof module !== 'undefined' && module.exports)
  ? require('./soceng.js')
  : { auditLogForSocialEngineering };

// Optional WASM engine (linear-time Rust regex). `wasm` avoids redeclaring
// the global wasmApi from wasm-loader.js.
const wasm = (typeof module !== 'undefined' && module.exports)
  ? require('./wasm-loader.js').wasmApi
  : wasmApi;

const CUSTOM_RULES_KEY = 'customRules';
const RULES_EXPORT_FORMAT = 'log-translator-rules';
const RULES_EXPORT_VERSION = 1;
const MAX_RULE_MATCH_LENGTH = 200;
const MAX_RULE_HEADLINE_LENGTH = 200;
const MAX_LOG_FILE_BYTES = 50 * 1024 * 1024;

/**
 * @param {number} value
 * @returns {string} rounded size with at most one decimal, e.g. "12.3"
 */
function formatSizeUnit(value) {
  const rounded = value < 10 ? Math.round(value * 10) / 10 : Math.round(value);
  return Number.isInteger(rounded) ? String(rounded) : rounded.toFixed(1);
}

/**
 * @param {number} bytes
 * @returns {string} human readable size, e.g. "12.3 MB"
 */
function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${formatSizeUnit(kb)} KB`;
  return `${formatSizeUnit(kb / 1024)} MB`;
}

/**
 * Guard against loading files that would freeze the browser tab.
 * @param {number} bytes
 * @param {number} [limit]
 * @returns {string|null} readable message or null when the size fits
 */
function checkLogSize(bytes, limit = MAX_LOG_FILE_BYTES, lang = 'pl') {
  if (!Number.isFinite(bytes) || bytes <= limit) return null;
  return i18n.t('input.tooBig', lang, { size: formatBytes(bytes), limit: formatBytes(limit) });
}

/**
 * Count lines in a log text, ignoring trailing line breaks.
 * @param {string} text
 * @returns {number}
 */
function countLines(text) {
  const body = String(text ?? '').trimEnd();
  if (!body) return 0;
  let count = 1;
  for (let i = body.indexOf('\n'); i !== -1; i = body.indexOf('\n', i + 1)) count++;
  return count;
}

/**
 * True when the text is really binary data (e.g. a tar inside a .gz) - the
 * first NUL byte is enough of a signal for logs, which never contain one.
 * @param {string} text
 * @returns {boolean}
 */
function looksBinary(text) {
  return String(text ?? '').slice(0, 10000).includes('\u0000');
}

/**
 * Note shown in place of a huge log - keeping it out of the textarea avoids slow browser layout.
 * @param {string} text
 * @param {string} [lang]
 * @returns {string}
 */
function largeInputNote(text, lang = 'pl') {
  const lines = countLines(text);
  const formattedLines = String(lines).replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
  return i18n.t('input.largeNote', lang, {
    size: formatBytes(String(text ?? '').length),
    lines: `${formattedLines} ${i18n.plural(lang, lines, LINE_FORMS)}`,
  });
}

/**
 * A hidden large log is the authoritative input until it is explicitly cleared.
 * Typing into the (empty) textarea must not silently discard it.
 * @param {string|null} hiddenText
 * @param {string} typedValue
 * @returns {string}
 */
function resolveInputText(hiddenText, typedValue) {
  return hiddenText !== null && hiddenText !== undefined ? hiddenText : typedValue;
}

/**
 * Masking changes only change how lines are displayed, so the expanded list and
 * any typed explanations should survive them.
 * @param {{lines: unknown, rulesKey?: string}} state
 * @param {unknown} lines
 * @param {string} rulesKey
 * @returns {boolean}
 */
function unparsedNeedsRebuild(state, lines, rulesKey) {
  return state.lines !== lines || state.rulesKey !== rulesKey;
}

function loadCustomRules() {
  try {
    return sanitizeCustomRules(JSON.parse(localStorage.getItem(CUSTOM_RULES_KEY) || '[]'));
  } catch (e) {
    return [];
  }
}

function saveCustomRules(rules) {
  try {
    localStorage.setItem(CUSTOM_RULES_KEY, JSON.stringify(rules));
  } catch (e) { /* storage may be blocked */ }
}

function sanitizeRule(entry) {
  if (!entry || typeof entry !== 'object') return null;
  const match = typeof entry.match === 'string' ? entry.match.trim().slice(0, MAX_RULE_MATCH_LENGTH) : '';
  const headline = typeof entry.headline === 'string' ? entry.headline.trim().slice(0, MAX_RULE_HEADLINE_LENGTH) : '';
  if (!match || !headline) return null;
  return { match, headline };
}

/**
 * Normalize a list of custom rules (or an exported { rules: [...] } object).
 * Invalid entries are dropped and duplicate match texts (case-insensitive) keep the first one.
 * @param {*} value
 * @returns {Array<{match: string, headline: string}>}
 */
function sanitizeCustomRules(value) {
  const list = Array.isArray(value) ? value : (value && Array.isArray(value.rules) ? value.rules : []);
  const out = [];
  const seen = new Set();
  for (const entry of list) {
    const rule = sanitizeRule(entry);
    if (!rule) continue;
    const key = rule.match.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(rule);
  }
  return out;
}

/**
 * Parse the contents of an exported rules file.
 * Accepts the { format, version, rules } wrapper as well as a plain array.
 * @param {string} text
 * @returns {Array<{match: string, headline: string}>}
 */
function parseCustomRulesFile(text, lang = 'pl') {
  let data;
  try {
    data = JSON.parse(text);
  } catch (e) {
    throw new Error(i18n.t('rules.badJson', lang));
  }
  if (!Array.isArray(data) && !(data && typeof data === 'object' && Array.isArray(data.rules))) {
    throw new Error(i18n.t('rules.noList', lang));
  }
  const rules = sanitizeCustomRules(data);
  if (!rules.length) throw new Error(i18n.t('rules.noValid', lang));
  return rules;
}

/**
 * @param {Array<{match: string, headline: string}>} rules
 * @returns {string}
 */
function serializeCustomRules(rules) {
  return JSON.stringify({
    format: RULES_EXPORT_FORMAT,
    version: RULES_EXPORT_VERSION,
    rules: sanitizeCustomRules(rules),
  }, null, 2) + '\n';
}

/**
 * Merge imported rules into the existing list.
 * Same match text (case-insensitive) updates the headline in place; other rules are appended.
 * @param {Array<{match: string, headline: string}>} existing
 * @param {Array<{match: string, headline: string}>} imported
 * @returns {{rules: Array<{match: string, headline: string}>, added: number, updated: number}}
 */
function mergeCustomRules(existing, imported) {
  const rules = sanitizeCustomRules(existing);
  const indexByMatch = new Map(rules.map((r, i) => [r.match.toLowerCase(), i]));
  let added = 0;
  let updated = 0;
  for (const rule of sanitizeCustomRules(imported)) {
    const key = rule.match.toLowerCase();
    if (indexByMatch.has(key)) {
      const index = indexByMatch.get(key);
      if (rules[index].headline !== rule.headline) {
        rules[index] = { match: rules[index].match, headline: rule.headline };
        updated++;
      }
    } else {
      indexByMatch.set(key, rules.length);
      rules.push(rule);
      added++;
    }
  }
  return { rules, added, updated };
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function prepareCustomRules(rules) {
  const prepared = [];
  for (const rule of rules || []) {
    if (rule && rule.match) {
      const match = String(rule.match);
      prepared.push({
        match: match.toLowerCase(),
        pattern: new RegExp(escapeRegExp(match), 'i'),
        headline: rule.headline,
      });
    }
  }
  return prepared;
}

/**
 * Turn unparsed lines that match a user rule into explained events.
 * @param {string[]} unparsedLines
 * @param {Array<{match: string, headline: string}>} rules
 * @returns {{events: import('./parser.js').LogEvent[], remaining: string[]}}
 */
function applyCustomRules(unparsedLines, rules) {
  const prepared = prepareCustomRules(rules);
  if (!prepared.length) return { events: [], remaining: unparsedLines.slice() };
  const events = [];
  const remaining = [];
  for (const line of unparsedLines) {
    const haystack = String(line).toLowerCase();
    const rule = prepared.find((r) => haystack.includes(r.match));
    if (!rule) {
      remaining.push(line);
      continue;
    }
    const event = parsePlainLineFn(line);
    event.extra.customExplanation = rule.headline;
    events.push(event);
  }
  return { events, remaining };
}

/**
 * Attach user explanations to matching events (returns copies, never mutates).
 * Without rules the input array is returned as-is to keep large logs fast.
 * @param {import('./parser.js').LogEvent[]} events
 * @param {Array<{match: string, headline: string}>} rules
 * @returns {import('./parser.js').LogEvent[]}
 */
function annotateWithCustomRules(events, rules) {
  const prepared = prepareCustomRules(rules);
  if (!prepared.length) return events;
  return events.map((ev) => {
    // Case-insensitive literal match without copying huge raw lines just to lowercase them.
    const haystack = `${ev.raw ?? ''}\n${ev.message ?? ''}`;
    const rule = prepared.find((r) => r.pattern.test(haystack));
    if (!rule) return ev;
    return Object.assign({}, ev, {
      extra: Object.assign({}, ev.extra, { customExplanation: rule.headline }),
    });
  });
}

/**
 * Group repeated events by explanation headline, host and severity.
 * @param {import('./parser.js').LogEvent[]} events
 * @param {(event: import('./parser.js').LogEvent) => {headline: string}} explain
 * @returns {Array<{key: string, headline: string, severity: string, host: string|null, items: import('./parser.js').LogEvent[]}>}
 */
function groupEvents(events, explain) {
  const groups = new Map();
  for (const ev of events) {
    const headline = explain(ev).headline;
    const key = JSON.stringify([headline, ev.host ?? null, ev.severity]);
    if (!groups.has(key)) {
      groups.set(key, { key, headline, severity: ev.severity, host: ev.host, items: [] });
    }
    groups.get(key).items.push(ev);
  }
  return [...groups.values()];
}

/**
 * Build the displayed groups: grouped repeats, or one group per event.
 * @param {import('./parser.js').LogEvent[]} events
 * @param {(event: import('./parser.js').LogEvent) => {headline: string}} explain
 * @param {boolean} [grouped]
 */
function buildEventGroups(events, explain, grouped = true) {
  if (grouped) return groupEvents(events, explain);
  return events.map((ev, index) => ({
    key: `event-${index}`,
    headline: explain(ev).headline,
    severity: ev.severity,
    host: ev.host,
    items: [ev],
  }));
}

/**
 * Compare two grouped views by their group keys.
 * @param {Array<any>} before
 * @param {Array<any>} after
 * @returns {{added: Array<any>, removed: Array<any>, common: number}}
 */
function diffGroups(before, after) {
  const beforeKeys = new Set(before.map((group) => group.key));
  const afterKeys = new Set(after.map((group) => group.key));
  return {
    added: after.filter((group) => !beforeKeys.has(group.key)),
    removed: before.filter((group) => !afterKeys.has(group.key)),
    common: after.filter((group) => beforeKeys.has(group.key)).length,
  };
}

/**
 * Newest-first question history: deduplicated by question, capped.
 * @param {Array<{question: string, answer: string}>} history
 * @param {string} question
 * @param {string} answer
 * @param {number} [max]
 * @returns {Array<{question: string, answer: string}>}
 */
function addQuestionToHistory(history, question, answer, max = 20) {
  const rest = history.filter((entry) => entry.question !== question);
  return [{ question, answer }, ...rest].slice(0, max);
}

const SEARCH_FIELDS = ['host', 'user', 'ip', 'process', 'source', 'severity', 'rule', 'message', 'raw', 'time', 'level'];

function compileSearchRegex(pattern, flags = '', lang = 'pl') {
  if (maskApi.hasNestedQuantifiers(pattern)) {
    /** @type {Error & {code?: string}} */
    const slow = new Error(i18n.t('search.errorSlowRegex', lang));
    slow.code = 'slow-regex';
    throw slow;
  }
  let clean = 'i';
  for (const flag of flags) {
    if (!'ims'.includes(flag)) throw new Error(i18n.t('search.errorUnknownFlag', lang));
    if (!clean.includes(flag)) clean += flag;
  }
  return new RegExp(pattern, clean);
}

/**
 * Parse the search box query into tokens.
 * Syntax: plain words (AND), "quoted phrases", field:value, /regex/ or re:pattern,
 * and a leading minus to negate any token.
 * Regex `/.../` (optional i/m/s flags) is only recognised when the closing slash ends
 * the word; otherwise the token is a literal word, so paths like /var/log/syslog
 * can be searched literally. Invalid regexes or unclosed quotes are reported in
 * `errors` and ignored while filtering.
 * @param {string} input
 * @returns {{tokens: Array<{raw: string, negated: boolean, field: string|null, value: string, needle: string, regex: RegExp|null}>, errors: Array<{raw: string, message: string}>}}
 */
function parseSearchQuery(input, lang = 'pl') {
  const text = String(input ?? '');
  const tokens = [];
  const errors = [];
  const isSpace = (ch) => /\s/.test(ch);
  let i = 0;

  while (i < text.length) {
    while (i < text.length && isSpace(text[i])) i++;
    if (i >= text.length) break;
    const tokenStart = i;
    let negated = false;
    if (text[i] === '-' && i + 1 < text.length && !isSpace(text[i + 1])) {
      negated = true;
      i++;
    }
    let field = null;
    const fieldMatch = /^([a-zA-Z]+):/.exec(text.slice(i));
    if (fieldMatch && SEARCH_FIELDS.includes(fieldMatch[1].toLowerCase())) {
      field = fieldMatch[1].toLowerCase();
      i += fieldMatch[0].length;
    }

    let value = '';
    let regex = null;
    let error = null;

    if (i >= text.length || isSpace(text[i])) {
      // A bare field with no value yet (e.g. "host:") - ignore while typing.
      continue;
    }

    if (text[i] === '"') {
      i++;
      let buf = '';
      let closed = false;
      while (i < text.length) {
        // Only \" and \\ are escapes; a lone backslash (e.g. in C:\Windows)
        // is literal and must survive the query parser.
        if (text[i] === '\\' && i + 1 < text.length && (text[i + 1] === '"' || text[i + 1] === '\\')) {
          buf += text[i + 1];
          i += 2;
          continue;
        }
        if (text[i] === '"') {
          closed = true;
          i++;
          break;
        }
        buf += text[i++];
      }
      if (!closed) error = i18n.t('search.errorUnclosedQuote', lang);
      else value = buf;
    } else if (text.slice(i, i + 3) === 're:') {
      i += 3;
      const patternStart = i;
      while (i < text.length && !isSpace(text[i])) i++;
      const pattern = text.slice(patternStart, i);
      if (pattern) {
        try {
          regex = compileSearchRegex(pattern, '', lang);
          value = pattern;
        } catch (e) {
          error = e.code === 'slow-regex' ? e.message : i18n.t('search.errorBadRegex', lang);
        }
      }
    } else if (text[i] === '/') {
      let j = i + 1;
      let buf = '';
      let closed = false;
      while (j < text.length) {
        if (text[j] === '\\' && j + 1 < text.length) {
          if (text[j + 1] === '/') {
            buf += '/';
            j += 2;
            continue;
          }
          buf += text[j] + text[j + 1];
          j += 2;
          continue;
        }
        if (text[j] === '/') {
          closed = true;
          j++;
          break;
        }
        buf += text[j++];
      }
      if (closed) {
        let k = j;
        while (k < text.length && !isSpace(text[k])) k++;
        const trailing = text.slice(j, k);
        if (trailing === '' || /^[ims]+$/.test(trailing)) {
          i = k;
          if (buf) {
            try {
              regex = compileSearchRegex(buf, trailing, lang);
              value = buf;
            } catch (e) {
              error = e.code === 'slow-regex' ? e.message : i18n.t('search.errorBadRegex', lang);
            }
          }
        } else {
          // An inner slash followed by more text (e.g. /var/log/syslog) - literal word.
          const wordStart = i;
          i = k;
          value = text.slice(wordStart, i);
        }
      } else {
        // No closing slash - treat the whole word as literal text.
        const wordStart = i;
        while (i < text.length && !isSpace(text[i])) i++;
        value = text.slice(wordStart, i);
      }
    } else {
      const wordStart = i;
      while (i < text.length && !isSpace(text[i])) i++;
      value = text.slice(wordStart, i);
    }

    const raw = text.slice(tokenStart, i);
    if (error) {
      errors.push({ raw, message: error });
    } else if (value) {
      tokens.push({ raw, negated, field, value, needle: value.toLowerCase(), regex });
    }
  }

  return { tokens, errors };
}

function searchHaystack(ev) {
  const rule = ev.rule || {};
  return [
    ev.host, ev.message, ev.raw, ev.user, ev.ip, ev.process, ev.source,
    rule.name, rule.id, ...(rule.groups || []),
  ].filter(Boolean).join(' ');
}

const lowerHaystackCache = new WeakMap();

function lowerSearchHaystack(ev) {
  let cached = lowerHaystackCache.get(ev);
  if (cached === undefined) {
    cached = searchHaystack(ev).toLowerCase();
    lowerHaystackCache.set(ev, cached);
  }
  return cached;
}

/**
 * Split text into plain and matched segments for the search tokens.
 * Negated tokens are skipped; field tokens highlight only their literal needle.
 * @param {string} text
 * @param {Array<{negated: boolean, field: string|null, needle: string, regex: RegExp|null}>} tokens
 * @returns {Array<{text: string, match: boolean}>}
 */
function highlightSegments(text, tokens) {
  const source = String(text ?? '');
  const spans = [];
  for (const token of tokens || []) {
    if (!token || token.negated) continue;
    if (token.regex) {
      let regex;
      try {
        regex = new RegExp(token.regex.source, token.regex.flags.includes('g') ? token.regex.flags : token.regex.flags + 'g');
      } catch (e) {
        continue;
      }
      const scanSource = source.length > MAX_REGEX_INPUT ? source.slice(0, MAX_REGEX_INPUT) : source;
      const wasmSpans = wasm.regexSpans(token.regex.source, token.regex.flags, scanSource);
      if (wasmSpans) {
        for (const found of wasmSpans) {
          if (found.end > found.start) spans.push([found.start, found.end]);
        }
        continue;
      }
      let m;
      while ((m = regex.exec(scanSource))) {
        if (m[0] === '') {
          regex.lastIndex += 1;
          continue;
        }
        spans.push([m.index, m.index + m[0].length]);
      }
    } else if (token.needle && !token.field) {
      const haystack = source.toLowerCase();
      let from = 0;
      let idx;
      while ((idx = haystack.indexOf(token.needle, from)) !== -1) {
        spans.push([idx, idx + token.needle.length]);
        from = idx + token.needle.length;
      }
    }
  }
  if (!spans.length) return [{ text: source, match: false }];
  spans.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged = [];
  for (const [start, end] of spans) {
    const last = merged[merged.length - 1];
    if (last && start <= last[1]) last[1] = Math.max(last[1], end);
    else merged.push([start, end]);
  }
  const segments = [];
  let pos = 0;
  for (const [start, end] of merged) {
    if (start > pos) segments.push({ text: source.slice(pos, start), match: false });
    segments.push({ text: source.slice(start, end), match: true });
    pos = end;
  }
  if (pos < source.length) segments.push({ text: source.slice(pos), match: false });
  return segments;
}

function fieldTextForSearch(ev, field) {
  switch (field) {
    case 'host': return ev.host ?? '';
    case 'user': return ev.user ?? '';
    case 'ip': return ev.ip ?? '';
    case 'process': return ev.process ?? '';
    case 'source': return ev.source ?? '';
    case 'severity':
      return [ev.severity, severityLabels[ev.severity], severityLabelsEn[ev.severity]].filter(Boolean).join(' ');
    case 'rule': {
      const rule = ev.rule || {};
      return [rule.name, rule.id, ...(rule.groups || [])].filter(Boolean).join(' ');
    }
    case 'message': return ev.message ?? '';
    case 'raw': return ev.raw ?? '';
    case 'time': return ev.time ?? '';
    case 'level': return ev.rule && ev.rule.level != null ? String(ev.rule.level) : '';
    default: return '';
  }
}

/**
 * @param {import('./parser.js').LogEvent[]} events
 * @param {{onlyImportant?: boolean, query?: string, severities?: string[], hosts?: string[], sources?: string[], fromMs?: number|null, toMs?: number|null}} [options]
 * @returns {import('./parser.js').LogEvent[]}
 */
function filterEvents(events, options = {}) {
  const onlyImportant = options.onlyImportant ?? false;
  const { tokens } = parseSearchQuery(options.query ?? '');
  const severities = options.severities ?? [];
  const hosts = options.hosts ?? [];
  const sources = options.sources ?? [];
  const fromMs = Number.isFinite(options.fromMs) ? options.fromMs : null;
  const toMs = Number.isFinite(options.toMs) ? options.toMs : null;
  const hasTimeRange = fromMs !== null || toMs !== null;
  const capRegexInput = (text) => (text.length > MAX_REGEX_INPUT ? text.slice(0, MAX_REGEX_INPUT) : text);
  return events.filter((ev) => {
    if (onlyImportant && ev.severity !== 'warning' && ev.severity !== 'critical') return false;
    if (hasTimeRange) {
      // A time filter means "this window" - events without a parseable time
      // cannot be placed in it and would silently break the promise.
      const time = ev.time ? Date.parse(ev.time) : NaN;
      if (Number.isNaN(time)) return false;
      if (fromMs !== null && time < fromMs) return false;
      if (toMs !== null && time > toMs) return false;
    }
    if (severities.length && !severities.includes(ev.severity)) return false;
    if (hosts.length && !hosts.includes(ev.host)) return false;
    if (sources.length && !sources.includes(ev.source)) return false;
    if (!tokens.length) return true;
    let lowerHaystack = null;
    let rawHaystack = null;
    for (const token of tokens) {
      let matched;
      if (token.field) {
        const fieldText = fieldTextForSearch(ev, token.field);
        if (token.regex) {
          const text = capRegexInput(fieldText);
          const viaWasm = wasm.regexTest(token.regex.source, token.regex.flags, text);
          matched = viaWasm !== null ? viaWasm : token.regex.test(text);
        } else {
          matched = fieldText.toLowerCase().includes(token.needle);
        }
      } else if (token.regex) {
        if (rawHaystack === null) rawHaystack = searchHaystack(ev);
        const text = capRegexInput(rawHaystack);
        const viaWasm = wasm.regexTest(token.regex.source, token.regex.flags, text);
        matched = viaWasm !== null ? viaWasm : token.regex.test(text);
      } else {
        if (lowerHaystack === null) lowerHaystack = lowerSearchHaystack(ev);
        matched = lowerHaystack.includes(token.needle);
      }
      if (token.negated ? matched : !matched) return false;
    }
    return true;
  });
}

const SEVERITY_ORDER = ['critical', 'warning', 'notice', 'info'];

function isAuthFailure(event) {
  const groups = event.rule ? event.rule.groups : [];
  if (groups.includes('authentication_failed') || groups.includes('authentication_failures')) return true;
  return /failed password/i.test(event.message || '');
}

function isAuthSuccess(event) {
  const groups = event.rule ? event.rule.groups : [];
  if (groups.includes('authentication_success')) return true;
  return /accepted password/i.test(event.message || '');
}

/**
 * Simple cross-event correlation for the incident banner.
 * @param {import('./parser.js').LogEvent[]} events
 * @returns {Array<{severity: 'warning'|'critical', headline: string, detail: string}>}
 */
/**
 * Client address of an event: the parsed field, or the first `from <IP>`
 * found in the message (sshd-style plaintext logs).
 * @param {import('./parser.js').LogEvent} ev
 * @returns {string|null}
 */
function eventAddress(ev) {
  if (ev.ip) return ev.ip;
  const match = /from (\d{1,3}(?:\.\d{1,3}){3})\b/.exec(ev.message || '');
  return match ? match[1] : null;
}

const BRUTE_FORCE_THRESHOLD = 5;
const BRUTE_FORCE_WINDOW_MS = 5 * 60 * 1000;

/**
 * Largest number of timestamps inside any sliding window.
 * @param {number[]} times
 * @param {number} windowMs
 * @returns {number}
 */
function maxInWindow(times, windowMs) {
  const sorted = [...times].sort((a, b) => a - b);
  let best = 0;
  let left = 0;
  for (let right = 0; right < sorted.length; right++) {
    while (sorted[right] - sorted[left] > windowMs) left++;
    best = Math.max(best, right - left + 1);
  }
  return best;
}

function detectIncidents(events) {
  const incidents = [];
  // Address -> { count, times[] } so a long log does not turn scattered
  // failures into a fake brute force.
  const failuresByIp = new Map();
  const reportedSuccess = new Set();
  for (const ev of events) {
    const address = eventAddress(ev);
    if (!address) continue;
    if (isAuthFailure(ev)) {
      const entry = failuresByIp.get(address) || { count: 0, times: [] };
      entry.count++;
      const parsed = ev.time ? Date.parse(ev.time) : NaN;
      if (!Number.isNaN(parsed)) entry.times.push(parsed);
      failuresByIp.set(address, entry);
    } else if (isAuthSuccess(ev) && failuresByIp.has(address) && !reportedSuccess.has(address)) {
      reportedSuccess.add(address);
      const count = failuresByIp.get(address).count;
      incidents.push({
        severity: 'critical',
        kind: 'successAfterFailures',
        ip: address,
        count,
        headline: i18n.t('incidents.successHeadline', 'pl', { ip: address }),
        detail: i18n.t('incidents.successDetail', 'pl', { count, ip: address }),
      });
    }
  }
  for (const [ip, entry] of failuresByIp) {
    const timed = entry.times.length > 0;
    const hits = timed ? maxInWindow(entry.times, BRUTE_FORCE_WINDOW_MS) : entry.count;
    if (hits >= BRUTE_FORCE_THRESHOLD) {
      incidents.push({
        severity: 'warning',
        kind: 'bruteForce',
        ip,
        count: timed ? hits : entry.count,
        windowed: timed,
        headline: i18n.t('incidents.bruteHeadline', 'pl', { ip }),
        detail: timed
          ? i18n.t('incidents.bruteDetailWindowed', 'pl', { count: hits })
          : i18n.t('incidents.bruteDetail', 'pl', { count: entry.count }),
      });
    }
  }
  return incidents;
}

/**
 * Incidents as a JSON string in the chosen language.
 * @param {Array<any>} incidents
 * @param {string} [lang]
 * @param {(text: string) => string} [maskText]
 * @returns {string}
 */
function buildIncidentsJson(incidents, lang = 'pl', maskText = (text) => text) {
  const rows = (Array.isArray(incidents) ? incidents : []).map((incident) => {
    const text = incidentText(incident, lang);
    return {
      severity: incident.severity,
      kind: incident.kind ?? null,
      ip: incident.ip ?? null,
      count: incident.count ?? null,
      headline: maskText(text.headline),
      detail: maskText(text.detail),
    };
  });
  return JSON.stringify(rows, null, 2);
}

/**
 * Display text of an incident in the chosen language.
 * @param {{headline: string, detail: string, kind?: string, ip?: string, count?: number, windowed?: boolean}} incident
 * @param {string} [lang]
 * @returns {{headline: string, detail: string}}
 */
function incidentText(incident, lang = 'pl') {
  if (!incident) return { headline: '', detail: '' };
  if (lang !== 'en' || (!incident.kind && incident.headline)) {
    return { headline: incident.headline, detail: incident.detail };
  }
  if (incident.kind === 'successAfterFailures') {
    return {
      headline: i18n.t('incidents.successHeadline', lang, { ip: incident.ip }),
      detail: i18n.t('incidents.successDetail', lang, { count: incident.count, ip: incident.ip }),
    };
  }
  return {
    headline: i18n.t('incidents.bruteHeadline', lang, { ip: incident.ip }),
    detail: i18n.t(incident.windowed ? 'incidents.bruteDetailWindowed' : 'incidents.bruteDetail', lang, { count: incident.count }),
  };
}

/**
 * Mask the headline only; the "×N" item count is appended afterwards so numeric custom
 * patterns cannot swallow it or consume numbering.
 * @param {string} headline
 * @param {number} count
 * @param {(text: string) => string} [maskText]
 * @returns {string}
 */
function maskedHeadlineWithCount(headline, count, maskText) {
  const mask = typeof maskText === 'function' ? maskText : (text) => text;
  return `${mask(String(headline ?? ''))}${count > 1 ? ` ×${count}` : ''}`;
}

/**
 * Shared PL/EN labels for the Markdown and HTML reports.
 * @param {boolean} en
 */
function reportLabels(en) {
  return en
    ? {
      title: 'Log analysis report',
      generated: 'Generated',
      masked: 'Sensitive data: masked (placeholders, e.g. [IP-1]).',
      counts: (events, cards) => `Events: ${events}, grouped cards: ${cards}`,
      confidence: CONFIDENCE_LABELS_EN,
      confidenceLabel: 'Confidence',
      severity: severityLabelsEn,
      risk: 'Threat scale',
      advice: 'What to do',
      hidden: (count) => `Suspicious content (${count})`,
      incidents: (count) => `Incidents (${count})`,
    }
    : {
      title: 'Raport z analizy logów',
      generated: 'Wygenerowano',
      masked: 'Dane wrażliwe: zamaskowane (placeholdery, np. [IP-1]).',
      counts: (events, cards) => `Zdarzeń: ${events}, pogrupowanych kart: ${cards}`,
      confidence: CONFIDENCE_LABELS,
      confidenceLabel: 'Pewność',
      severity: severityLabels,
      risk: 'Skala zagrożenia',
      advice: 'Co zrobić',
      hidden: (count) => `Podejrzana treść (${count})`,
      incidents: (count) => `Incydenty (${count})`,
    };
}

/**
 * Build a Markdown report from rendered groups.
 * @param {Array<{headline: string, severity: string, host: string|null, items: import('./parser.js').LogEvent[]}>} groups
 * @param {(event: import('./parser.js').LogEvent, lang?: string) => {detail: string, confidence: string, risk?: any, advice?: string}} explain
 * @param {{maskText?: (text: string) => string, masked?: boolean, lang?: string, incidents?: Array<{headline: string, detail: string}>, hiddenFindings?: Array<{line: number, kind: string, detail: string, snippet: string}>}} [options]
 * @returns {string}
 */
function buildMarkdownReport(groups, explain, options = {}) {
  const maskText = typeof options.maskText === 'function' ? options.maskText : (text) => text;
  const mask = (value) => maskText(String(value ?? ''));
  const en = options.lang === 'en';
  const labels = reportLabels(en);
  const lines = [];
  lines.push(`# ${labels.title}`);
  lines.push('');
  lines.push(`${labels.generated}: ${new Date().toLocaleString(en ? 'en-GB' : 'pl-PL')}`);
  if (options.masked === true) lines.push(labels.masked);
  const totalEvents = groups.reduce((sum, g) => sum + g.items.length, 0);
  lines.push(labels.counts(totalEvents, groups.length));
  lines.push('');
  const incidents = Array.isArray(options.incidents) ? options.incidents : [];
  if (incidents.length) {
    lines.push(`## ${labels.incidents(incidents.length)}`);
    lines.push('');
    for (const incident of incidents) {
      const text = incidentText(incident, en ? 'en' : 'pl');
      lines.push(`- **${mask(text.headline)}** - ${mask(text.detail)}`);
    }
    lines.push('');
  }
  const hiddenFindings = Array.isArray(options.hiddenFindings) ? options.hiddenFindings : [];
  if (hiddenFindings.length) {
    lines.push(`## ${labels.hidden(hiddenFindings.length)}`);
    lines.push('');
    for (const finding of hiddenFindings) {
      lines.push(`- ${hiddenFindingText(finding, en ? 'en' : 'pl', mask)}`);
    }
    lines.push('');
  }
  for (const sev of SEVERITY_ORDER) {
    const inSeverity = groups.filter((g) => g.severity === sev);
    if (!inSeverity.length) continue;
    lines.push(`## ${labels.severity[sev]} (${inSeverity.length})`);
    lines.push('');
    for (const group of inSeverity) {
      const explanation = explain(group.items[0], options.lang);
      lines.push(`### ${maskedHeadlineWithCount(group.headline, group.items.length, maskText)}`);
      const host = group.host === null || group.host === undefined ? '-' : mask(group.host);
      lines.push(`- Host: ${host}`);
      lines.push(`- ${labels.confidenceLabel}: ${labels.confidence[explanation.confidence] ?? explanation.confidence}`);
      lines.push('');
      lines.push(mask(explanation.detail));
      lines.push('');
      if (explanation.risk) lines.push(`- ${labels.risk}: ${explanation.risk.label} (${explanation.risk.rank}/${explanation.risk.max})`);
      if (explanation.advice) lines.push(`- ${labels.advice}: ${mask(explanation.advice)}`);
      lines.push('');
      // A fence longer than any backtick run in the content - a log line must
      // not be able to close the code block and inject Markdown/HTML.
      const rawFirst = mask(group.items[0].raw).split('\n')[0].slice(0, 500);
      const longestRun = (rawFirst.match(/`+/g) || []).reduce((max, run) => Math.max(max, run.length), 0);
      const fence = '`'.repeat(Math.max(3, longestRun + 1));
      lines.push(fence);
      lines.push(rawFirst);
      lines.push(fence);
      lines.push('');
    }
  }
  return lines.join('\n');
}

/**
 * Escape a CSV cell (RFC 4180: quote when the value contains a comma,
 * double quote, CR or LF).
 * @param {*} value
 * @returns {string}
 */
function csvEscape(value) {
  let s = String(value ?? '');
  // Spreadsheet formula injection: Excel/Sheets execute cells starting with
  // = + - @ (a log line can carry an attacker-chosen value). A leading quote
  // keeps them as text; plain numbers stay numbers.
  if (/^[=+@\t\r]/.test(s) || (/^-/.test(s) && s.length > 1 && !/^-?[\d.]/.test(s))) s = "'" + s;
  if (/[",\n\r]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
  return s;
}

/**
 * Build a CSV report from rendered groups.
 * Columns: severity, headline, host, events, confidence, detail.
 * @param {Array<{headline: string, severity: string, host: string|null, items: import('./parser.js').LogEvent[]}>} groups
 * @param {(event: import('./parser.js').LogEvent, lang?: string) => {detail: string, confidence: string, risk?: any, advice?: string}} explain
 * @param {{maskText?: (text: string) => string, masked?: boolean, lang?: string}} [options]
 * @returns {Array<{severity: string, headline: string, host: string, events: number, confidence: string, detail: string, risk: string, advice: string}>}
 */
function buildCsvReportRows(groups, explain, options = {}) {
  const maskText = typeof options.maskText === 'function' ? options.maskText : (text) => text;
  /** @type {Array<{severity: string, headline: string, host: string, events: number, confidence: string, detail: string, risk: string, advice: string}>} */
  const rows = [];
  for (const group of groups) {
    const explanation = explain(group.items[0], options.lang);
    const headline = maskedHeadlineWithCount(group.headline, group.items.length, maskText);
    const host = group.host === null || group.host === undefined ? '-' : maskText(String(group.host));
    const detail = maskText(explanation.detail);
    const advice = explanation.advice ? maskText(explanation.advice) : '';
    rows.push({
      severity: group.severity,
      headline,
      host,
      events: group.items.length,
      confidence: explanation.confidence ?? '',
      detail,
      risk: explanation.risk ? `${explanation.risk.label} (${explanation.risk.rank}/${explanation.risk.max})` : '',
      advice: advice ?? '',
    });
  }
  return rows;
}

function buildCsvReport(groups, explain, options = {}) {
  const rows = buildCsvReportRows(groups, explain, options);
  const lines = ['severity,headline,host,events,confidence,detail,risk,advice'];
  for (const row of rows) {
    const values = [row.severity, row.headline, row.host, String(row.events), row.confidence, row.detail, row.risk, row.advice];
    lines.push(values.map(csvEscape).join(','));
  }
  return lines.join('\n');
}

function buildJsonReport(groups, explain, options = {}) {
  return JSON.stringify(buildCsvReportRows(groups, explain, options), null, 2);
}

/**
 * Join the raw lines of the visible events, one event per block.
 * @param {import('./parser.js').LogEvent[]} events
 * @param {(text: string) => string} [maskText]
 * @returns {string}
 */
function buildRawLinesExport(events, maskText = (text) => text) {
  const mask = typeof maskText === 'function' ? maskText : (text) => text;
  return events
    .filter((ev) => ev && ev.raw)
    .map((ev) => mask(String(ev.raw)))
    .join('\n');
}

function buildHtmlReport(groups, explain, options = {}) {
  const en = options.lang === 'en';
  const labels = reportLabels(en);
  const rows = buildCsvReportRows(groups, explain, options);
  const esc = (value) => String(value ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const header = ['severity', 'headline', 'host', 'events', 'confidence', 'detail', 'risk', 'advice'];
  const headerCells = header.map((h) => `<th>${esc(h)}</th>`).join('');
  const bodyRows = rows.map((row) => {
    const cells = [row.severity, row.headline, row.host, String(row.events), row.confidence, row.detail, row.risk, row.advice].map((v) => `<td>${esc(v)}</td>`).join('');
    return `<tr class="severity--${esc(row.severity)}">${cells}</tr>`;
  }).join('\n');
  const totalEvents = groups.reduce((sum, g) => sum + g.items.length, 0);
  const generated = new Date().toLocaleString(en ? 'en-GB' : 'pl-PL');
  return `<!DOCTYPE html>
<html lang="${en ? 'en' : 'pl'}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(labels.title)}</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 72rem; padding: 0 1rem; color: #1f2328; }
  h1 { font-size: 1.4rem; }
  table { border-collapse: collapse; width: 100%; }
  th, td { border: 1px solid #d0d7de; padding: 6px 8px; text-align: left; vertical-align: top; }
  th { background: #f6f8fa; white-space: nowrap; }
  tr.severity--critical td:first-child { color: #b42318; font-weight: 600; }
  tr.severity--warning td:first-child { color: #9a6700; font-weight: 600; }
  tr.severity--notice td:first-child { color: #0969da; }
  @media print { body { margin: 0; } }
</style>
</head>
<body>
<h1>${esc(labels.title)}</h1>
<p>${esc(labels.generated)}: ${esc(generated)}</p>
<p>${esc(labels.counts(totalEvents, groups.length))}</p>
<table>
<thead><tr>${headerCells}</tr></thead>
<tbody>${bodyRows}</tbody>
</table>
</body>
</html>`;
}

/**
 * Bucket events with a parseable time into N equal time slots.
 * @param {import('./parser.js').LogEvent[]} events
 * @param {number} bucketCount
 * @returns {{buckets: number[], min: number|null, max: number|null, bucketMs: number}}
 */
function computeHistogram(events, bucketCount = 24) {
  // Guard against 0/negative/NaN bucket counts: at least one bucket is
  // needed, otherwise assignments to buckets[-1] would be lost.
  const n = Math.max(1, Math.floor(bucketCount) || 1);
  const times = [];
  let min = Infinity;
  let max = -Infinity;
  for (const ev of events) {
    if (!ev.time) continue;
    const t = Date.parse(ev.time);
    if (Number.isNaN(t)) continue;
    times.push(t);
    if (t < min) min = t;
    if (t > max) max = t;
  }
  if (!times.length) return { buckets: [], min: null, max: null, bucketMs: 0 };
  const buckets = Array.from({ length: n }, () => 0);
  if (max === min) {
    buckets[0] = times.length;
    return { buckets, min, max, bucketMs: 0 };
  }
  const span = max - min;
  for (const t of times) {
    const index = Math.min(n - 1, Math.floor(((t - min) / span) * n));
    buckets[index]++;
  }
  return { buckets, min, max, bucketMs: span / n };
}

/**
 * Time range covered by one histogram bar.
 * @param {number} min
 * @param {number} bucketMs
 * @param {number} index
 * @param {number} bucketCount
 * @param {number} max
 * @returns {{fromMs: number, toMs: number}}
 */
function bucketTimeRange(min, bucketMs, index, bucketCount, max) {
  if (!bucketMs) return { fromMs: min, toMs: min };
  return {
    fromMs: min + bucketMs * index,
    toMs: index === bucketCount - 1 ? max : min + bucketMs * (index + 1),
  };
}

/**
 * True when a chart bar lies outside the active time filter (it is dimmed).
 * @param {number} barFrom
 * @param {number} barTo
 * @param {number|null} fromMs
 * @param {number|null} toMs
 * @returns {boolean}
 */
function barOutsideRange(barFrom, barTo, fromMs, toMs) {
  if (fromMs === null && toMs === null) return false;
  if (fromMs !== null && barTo <= fromMs) return true;
  if (toMs !== null && barFrom >= toMs) return true;
  return false;
}

/**
 * Bucket events with a parseable time into N equal time slots.
 * @param {import('./parser.js').LogEvent[]} events
 * @param {number} bucketCount
 * @returns {number[]}
 */
function histogramByTime(events, bucketCount = 24) {
  return computeHistogram(events, bucketCount).buckets;
}

/**
 * @param {import('./parser.js').LogEvent[]} events
 * @param {number} limit
 * @returns {Array<{host: string, count: number}>}
 */
function topHosts(events, limit = 5) {
  const counts = new Map();
  for (const ev of events) {
    if (!ev.host) continue;
    counts.set(ev.host, (counts.get(ev.host) || 0) + 1);
  }
  return [...counts.entries()]
    .map(([host, count]) => ({ host, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, limit);
}

/**
 * Read a byte stream as UTF-8 text, refusing to buffer more than `limit`
 * bytes - a small compressed file can otherwise expand into gigabytes and
 * freeze the tab.
 * @param {ReadableStream<Uint8Array>} stream
 * @param {number} limit
 * @param {string} [lang]
 * @returns {Promise<string>}
 */
async function readStreamWithLimit(stream, limit, lang = 'pl') {
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > limit) {
        if (typeof reader.cancel === 'function') await reader.cancel();
        /** @type {Error & {code?: string}} */
        const err = new Error(i18n.t('input.unpackedTooBig', lang, { limit: formatBytes(limit) }));
        err.code = 'unpacked-too-big';
        throw err;
      }
      chunks.push(value);
    }
  } finally {
    if (typeof reader.releaseLock === 'function') reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let pos = 0;
  for (const chunk of chunks) {
    merged.set(chunk, pos);
    pos += chunk.length;
  }
  return new TextDecoder().decode(merged);
}

/**
 * Decompress gzip bytes to text using the browser's DecompressionStream.
 * @param {ArrayBuffer|Uint8Array|Buffer} buffer
 * @param {number} [maxBytes]
 * @param {string} [lang]
 * @returns {Promise<string>}
 */
async function gunzipText(buffer, maxBytes = MAX_LOG_FILE_BYTES, lang = 'pl') {
  const stream = new Blob([/** @type {any} */ (buffer)]).stream().pipeThrough(new DecompressionStream('gzip'));
  try {
    return await readStreamWithLimit(stream, maxBytes, lang);
  } catch (e) {
    if (e && e.code === 'unpacked-too-big') throw e;
    // The raw stream error is an unreadable browser message.
    /** @type {Error & {code?: string}} */
    const err = new Error(i18n.t('input.badGzip', lang));
    err.code = 'bad-gzip';
    throw err;
  }
}

/**
 * Extract text entries from a ZIP archive (stored or deflate).
 * @param {ArrayBuffer|Uint8Array|Buffer} buffer
 * @returns {Promise<Array<{name: string, text: string}>>}
 */
async function extractZipEntries(buffer, lang = 'pl', maxBytes = MAX_LOG_FILE_BYTES) {
  const bytes = new Uint8Array(buffer);
  if (bytes.length < 22) throw new Error(i18n.t('input.zipInvalid', lang));
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const readUint64 = (pos) => {
    const value = view.getBigUint64(pos, true);
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(i18n.t('input.zipCorrupt', lang));
    return Number(value);
  };

  let eocd = -1;
  const minPos = Math.max(0, bytes.length - 22 - 65535);
  for (let i = bytes.length - 22; i >= minPos; i--) {
    if (view.getUint32(i, true) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error(i18n.t('input.zipInvalid', lang));
  if (view.getUint16(eocd + 4, true) !== 0 || view.getUint16(eocd + 6, true) !== 0) {
    throw new Error(i18n.t('input.zipMultiDisk', lang));
  }

  let entryCount = view.getUint16(eocd + 10, true);
  let cdSize = view.getUint32(eocd + 12, true);
  let offset = view.getUint32(eocd + 16, true);
  // ZIP64 archives put sentinels in the classic EOCD and the real counts,
  // sizes and offset in a ZIP64 record right before it.
  if (entryCount === 0xffff || cdSize === 0xffffffff || offset === 0xffffffff) {
    const locatorPos = eocd - 20;
    if (locatorPos >= 0 && view.getUint32(locatorPos, true) === 0x07064b50) {
      const zip64Pos = readUint64(locatorPos + 8);
      if (zip64Pos + 56 <= bytes.length && view.getUint32(zip64Pos, true) === 0x06064b50) {
        entryCount = readUint64(zip64Pos + 32);
        cdSize = readUint64(zip64Pos + 40);
        offset = readUint64(zip64Pos + 48);
      }
    }
  }
  if (offset + cdSize > bytes.length) throw new Error(i18n.t('input.zipCorrupt', lang));

  const out = [];
  let totalText = 0;
  for (let n = 0; n < entryCount; n++) {
    if (offset + 46 > bytes.length || view.getUint32(offset, true) !== 0x02014b50) throw new Error(i18n.t('input.zipCorrupt', lang));
    const flags = view.getUint16(offset + 8, true);
    const method = view.getUint16(offset + 10, true);
    const uncompressedSize = view.getUint32(offset + 24, true);
    let compressedSize = view.getUint32(offset + 20, true);
    const nameLen = view.getUint16(offset + 28, true);
    const extraLen = view.getUint16(offset + 30, true);
    const commentLen = view.getUint16(offset + 32, true);
    let localOffset = view.getUint32(offset + 42, true);
    const name = new TextDecoder().decode(bytes.subarray(offset + 46, offset + 46 + nameLen));
    // ZIP64 extra field (id 1) holds 64-bit values that were replaced by
    // 0xFFFFFFFF in the classic header, in order: uncompressed, compressed,
    // local header offset - only the ones actually replaced.
    let extraPos = offset + 46 + nameLen;
    const extraEnd = extraPos + extraLen;
    while (extraPos + 4 <= extraEnd) {
      const headerId = view.getUint16(extraPos, true);
      const dataSize = view.getUint16(extraPos + 2, true);
      if (headerId === 0x0001) {
        let p = extraPos + 4;
        const end = Math.min(p + dataSize, extraEnd);
        if (uncompressedSize === 0xffffffff && p + 8 <= end) p += 8;
        if (compressedSize === 0xffffffff && p + 8 <= end) {
          compressedSize = readUint64(p);
          p += 8;
        }
        if (localOffset === 0xffffffff && p + 8 <= end) {
          localOffset = readUint64(p);
          p += 8;
        }
      }
      extraPos += 4 + dataSize;
    }
    offset += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith('/')) continue;
    // Encrypted entries (general purpose bit 0) cannot be read without the password.
    if (flags & 1) continue;
    if (localOffset + 30 > bytes.length) throw new Error(i18n.t('input.zipCorrupt', lang));
    const localNameLen = view.getUint16(localOffset + 26, true);
    const localExtraLen = view.getUint16(localOffset + 28, true);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    if (dataStart + compressedSize > bytes.length) throw new Error(i18n.t('input.zipCorrupt', lang));
    const data = bytes.subarray(dataStart, dataStart + compressedSize);
    let text = null;
    try {
      if (method === 0) {
        if (totalText + data.length > maxBytes) throw Object.assign(new Error(i18n.t('input.unpackedTooBig', lang, { limit: formatBytes(maxBytes) })), { code: 'unpacked-too-big' });
        text = new TextDecoder().decode(data);
      } else if (method === 8) {
        const stream = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
        text = await readStreamWithLimit(stream, maxBytes - totalText, lang);
      }
    } catch (e) {
      if (e && e.code === 'unpacked-too-big') throw e;
      text = null;
    }
    if (text !== null) totalText += text.length;
    if (text !== null && !text.includes('\u0000')) out.push({ name, text });
  }
  return out;
}

/**
 * Basic auth header that survives non-ASCII credentials.
 * @param {string} user
 * @param {string} pass
 * @returns {string}
 */
function basicAuth(user, pass) {
  const bytes = new TextEncoder().encode(`${user}:${pass}`);
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return 'Basic ' + btoa(binary);
}

/**
 * Turn Graylog API search results into log lines our parser understands.
 * JSON payloads are kept verbatim; plain messages are wrapped as GELF.
 * @param {{messages?: Array<{message?: Record<string, any>}>}} data
 * @returns {string[]}
 */
function extractGraylogLines(data) {
  const messages = Array.isArray(data?.messages) ? data.messages : [];
  const lines = [];
  for (const entry of messages) {
    const m = entry?.message || {};
    const inner = m.message;
    if (typeof inner === 'string' && inner.trim().startsWith('{')) {
      lines.push(inner);
      continue;
    }
    const wrapped = {
      version: '1.1',
      host: m.source ?? m.host ?? null,
      short_message: typeof inner === 'string' ? inner : JSON.stringify(inner ?? m),
      timestamp: m.timestamp ? Date.parse(m.timestamp) / 1000 : undefined,
      level: typeof m.level === 'number' ? m.level : undefined,
    };
    lines.push(JSON.stringify(wrapped));
  }
  return lines;
}

/**
 * Turn Wazuh indexer search results into log lines (alerts are JSON).
 * @param {{hits?: {hits?: Array<{_source?: object}>}}} data
 * @returns {string[]}
 */
/**
 * Grafana Loki query_range response -> log lines (newest stream first order kept).
 * @param {{data?: {result?: Array<{values?: Array<[string, string]>}>}}} data
 * @returns {string[]}
 */
function extractLokiLines(data) {
  const result = data && data.data && Array.isArray(data.data.result) ? data.data.result : [];
  const lines = [];
  for (const stream of result) {
    for (const value of stream && stream.values || []) {
      if (Array.isArray(value) && typeof value[1] === 'string') lines.push(value[1]);
    }
  }
  return lines;
}

function extractWazuhIndexerLines(data) {
  const hits = Array.isArray(data?.hits?.hits) ? data.hits.hits : [];
  // Hits without a usable _source carry no log data - skip them instead of
  // emitting a literal "null" line.
  return hits
    .filter((hit) => hit && typeof hit._source === 'object' && hit._source !== null)
    .map((hit) => JSON.stringify(hit._source));
}

const API_TIMEOUT_MS = 30000;
const API_PAGE_SIZE = 500;

/**
 * True when the URL uses plain http:// to a non-local host (credentials would travel unencrypted).
 * @param {string} url
 * @returns {boolean}
 */
function isInsecureApiUrl(url) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'http:') return false;
    return !['localhost', '127.0.0.1', '[::1]', '::1'].includes(parsed.hostname.toLowerCase());
  } catch (e) {
    return false;
  }
}

/**
 * True when the URL is plain http to a remote host and the user has not
 * explicitly allowed it - sending credentials or logs in clear text.
 * @param {string} url
 * @param {boolean} allowHttp
 * @returns {boolean}
 */
function httpBlocked(url, allowHttp) {
  return !allowHttp && isInsecureApiUrl(url);
}

/**
 * True when the endpoint stays on this machine (localhost/loopback).
 * @param {string} url
 * @returns {boolean}
 */
function isLocalEndpoint(url) {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return ['localhost', '127.0.0.1', '[::1]', '::1'].includes(host);
  } catch (e) {
    return true; // empty or unparseable - the default endpoint is local
  }
}

/**
 * Confirmation text before sending log data to AI, or null when nothing can
 * leave the machine unmasked.
 * @param {{endpoint: string, maskingEnabled: boolean, lang?: string}} params
 * @returns {string|null}
 */
/** Remote AI host the user already approved (in memory only). */
let approvedAIHost = null;

/**
 * Confirmation text when the endpoint host was not approved yet.
 * @param {string} endpoint
 * @param {string} [lang]
 * @returns {string|null}
 */
function aiPinWarning(endpoint, lang = 'pl') {
  if (isLocalEndpoint(endpoint)) return null;
  const host = new URL(endpoint).host;
  if (host === approvedAIHost) return null;
  return i18n.t('ai.pinConfirm', lang, { host });
}

/**
 * Remember a host after the user accepted it.
 * @param {string} endpoint
 */
function approveAIHost(endpoint) {
  if (isLocalEndpoint(endpoint)) return;
  approvedAIHost = new URL(endpoint).host;
}

function resetAIHostApproval() {
  approvedAIHost = null;
}

function aiSendWarning({ maskingEnabled, lang = 'pl' }) {
  if (!maskingEnabled) return i18n.t('ai.guardUnmasked', lang);
  return null;
}

/**
 * Ask before a risky AI send (new remote host, unmasked data), then remember
 * an approved host.
 * @param {string} endpoint
 * @returns {boolean}
 */
function confirmAISend(endpoint) {
  const messages = [
    aiPinWarning(endpoint, uiLang),
    aiSendWarning({ maskingEnabled: currentMasker().enabled, lang: uiLang }),
  ].filter(Boolean);
  if (messages.length && !window.confirm(messages.join(' '))) return false;
  approveAIHost(endpoint);
  return true;
}

/**
 * Injection-style findings in the text that would be sent to the model.
 * @param {string} text
 * @returns {Array<{line: number, category: string, detail: string}>}
 */
function aiAttackFindings(text) {
  const source = String(text ?? '');
  if (!source) return [];
  return soceng.auditLogForSocialEngineering(source)
    .filter((finding) => finding.category === 'ai-attack' || finding.category === 'instruction');
}

/**
 * Decide whether an AI request may leave the app.
 * @param {{blocked?: boolean, localOnly?: boolean, requireMasking?: boolean, maskingEnabled?: boolean, endpoint?: string}} options
 * @returns {string|null} i18n key of the blocking reason, or null when allowed
 */
function aiEgressBlock(options = {}) {
  if (options.blocked) return 'ai.blocked';
  if (options.localOnly && !isLocalEndpoint(options.endpoint || '')) return 'ai.blockedRemote';
  if (options.requireMasking && !options.maskingEnabled) return 'ai.blockedUnmasked';
  return null;
}

/**
 * Translate the chosen range (relative seconds or custom datetime-local bounds) into absolute times.
 * @param {string} rangeValue
 * @param {string} customFrom
 * @param {string} customTo
 * @param {number} [nowMs]
 * @returns {{kind: 'relative'|'custom', fromMs: number, toMs: number, rangeSeconds: number}}
 */
function resolveApiTimeRange(rangeValue, customFrom, customTo, nowMs = Date.now(), lang = 'pl') {
  if (rangeValue === 'custom') {
    if (!customFrom || !customTo) throw new Error(i18n.t('api.rangeMissing', lang));
    const fromMs = new Date(customFrom).getTime();
    const toMs = new Date(customTo).getTime();
    if (!Number.isFinite(fromMs) || !Number.isFinite(toMs)) throw new Error(i18n.t('api.rangeInvalid', lang));
    if (fromMs >= toMs) throw new Error(i18n.t('api.rangeOrder', lang));
    return { kind: 'custom', fromMs, toMs, rangeSeconds: Math.max(1, Math.round((toMs - fromMs) / 1000)) };
  }
  const seconds = Math.max(1, Math.floor(Number(rangeValue)) || 3600);
  return { kind: 'relative', fromMs: nowMs - seconds * 1000, toMs: nowMs, rangeSeconds: seconds };
}

/**
 * Build one page request for Graylog (universal search) or Wazuh indexer (OpenSearch query).
 * @param {'graylog'|'wazuh'|'loki'} kind
 * @param {string} base
 * @param {{kind: string, fromMs: number, toMs: number, rangeSeconds: number}} range
 * @param {number} offset
 * @param {number} pageSize
 * @param {string} [query] - custom query (Loki selector / Graylog query)
 * @returns {{url: string, options: {method: string, headers?: object, body?: string}}}
 */
function buildApiRequest(kind, base, range, offset, pageSize, query = '') {
  const cleanBase = String(base).replace(/\/+$/, '');
  if (kind === 'loki') {
    // Loki wants nanosecond bounds and a LogQL selector (no offset paging).
    const selector = String(query ?? '').trim() || '{job=~".+"}';
    const startNs = BigInt(Math.round(range.fromMs)) * 1000000n;
    const endNs = BigInt(Math.round(range.toMs)) * 1000000n;
    return {
      url: `${cleanBase}/loki/api/v1/query_range?query=${encodeURIComponent(selector)}&start=${startNs}&end=${endNs}&limit=${pageSize}&direction=backward`,
      options: { method: 'GET' },
    };
  }
  if (kind === 'graylog') {
    if (range.kind === 'custom') {
      const from = encodeURIComponent(new Date(range.fromMs).toISOString());
      const to = encodeURIComponent(new Date(range.toMs).toISOString());
      return {
        url: `${cleanBase}/api/search/universal/absolute?query=${encodeURIComponent(String(query ?? '').trim() || '*')}&from=${from}&to=${to}&limit=${pageSize}&offset=${offset}`,
        options: { method: 'GET' },
      };
    }
    return {
      url: `${cleanBase}/api/search/universal/relative?query=${encodeURIComponent(String(query ?? '').trim() || '*')}&range=${range.rangeSeconds}&limit=${pageSize}&offset=${offset}`,
      options: { method: 'GET' },
    };
  }
  const body = {
    from: offset,
    size: pageSize,
    sort: [{ '@timestamp': 'desc' }],
    query: {
      range: {
        '@timestamp': {
          gte: new Date(range.fromMs).toISOString(),
          lte: new Date(range.toMs).toISOString(),
        },
      },
    },
  };
  return {
    url: `${cleanBase}/wazuh-alerts-*/_search`,
    options: { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) },
  };
}

/**
 * Fetch with an AbortController timeout and a readable timeout error.
 * @param {string} url
 * @param {any} options
 * @param {Function} [fetchImpl]
 * @param {number} [timeoutMs]
 * @returns {Promise<{response: Response, data: any}>}
 */
async function fetchJsonWithTimeout(url, options = {}, fetchImpl = fetch, timeoutMs = API_TIMEOUT_MS, lang = 'pl') {
  const controller = new AbortController();
  const timeoutMessage = i18n.t('api.serverTimeout', lang, { seconds: Math.round(timeoutMs / 1000) });
  const external = options.signal;
  let cancelled = false;
  const onExternalAbort = () => {
    cancelled = true;
    controller.abort();
  };
  if (external) {
    if (external.aborted) onExternalAbort();
    else external.addEventListener('abort', onExternalAbort, { once: true });
  }
  const timer = timeoutMs > 0
    ? setTimeout(() => controller.abort(), timeoutMs)
    : null;
  const aborted = new Promise((resolve, reject) => {
    if (controller.signal.aborted) {
      reject(new Error('aborted'));
      return;
    }
    controller.signal.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
  });
  try {
    const response = await Promise.race([
      fetchImpl(url, Object.assign({}, options, { signal: controller.signal })),
      aborted,
    ]);
    // The deadline must also cover reading the body: a server can send headers
    // quickly and then stall forever.
    const data = response.ok ? await Promise.race([response.json(), aborted]) : null;
    return { response, data };
  } catch (err) {
    if (cancelled) {
      /** @type {Error & {code?: string}} */
      const cancelErr = new Error(i18n.t('api.cancelled', lang));
      cancelErr.code = 'api-cancelled';
      throw cancelErr;
    }
    if (controller.signal.aborted) {
      /** @type {Error & {code?: string}} */
      const timeoutErr = new Error(timeoutMessage);
      timeoutErr.code = 'api-timeout';
      throw timeoutErr;
    }
    throw err;
  } finally {
    if (timer) clearTimeout(timer);
    if (external) external.removeEventListener('abort', onExternalAbort);
  }
}

async function fetchWithTimeout(url, options = {}, fetchImpl = fetch, timeoutMs = API_TIMEOUT_MS, lang = 'pl') {
  const { response } = await fetchJsonWithTimeout(url, options, fetchImpl, timeoutMs, lang);
  return response;
}

/**
 * Fetch logs from Graylog or Wazuh indexer page by page, up to the requested limit.
 * @param {{kind: 'graylog'|'wazuh'|'loki', base: string, user?: string, pass?: string, limit?: number, range: {kind: string, fromMs: number, toMs: number, rangeSeconds: number}, fetchImpl?: Function, timeoutMs?: number, pageSize?: number, onProgress?: Function, signal?: AbortSignal, lang?: string, query?: string}} params
 * @returns {Promise<{lines: string[], pages: number, total: number|null}>}
 */
async function fetchApiLogs({
  kind,
  base,
  user = '',
  pass = '',
  limit = 100,
  range,
  fetchImpl = fetch,
  timeoutMs = API_TIMEOUT_MS,
  pageSize = API_PAGE_SIZE,
  onProgress = () => {},
  signal = undefined,
  lang = 'pl',
  query = '',
}) {
  const max = Math.max(1, Math.min(10000, Math.floor(Number(limit)) || 100));
  const perPage = Math.max(1, Math.min(pageSize, max));
  const auth = { Authorization: basicAuth(user, pass) };
  const lines = [];
  let offset = 0;
  let pages = 0;
  let total = null;

  while (lines.length < max) {
    const size = Math.min(perPage, max - lines.length);
    onProgress({ pages, loaded: lines.length, limit: max });
    const request = buildApiRequest(kind, base, range, offset, size, query);
    const options = Object.assign({}, request.options, {
      headers: Object.assign({}, auth, request.options.headers || {}),
    });
    if (signal) /** @type {any} */ (options).signal = signal;
    let data;
    try {
      const result = await fetchJsonWithTimeout(request.url, options, fetchImpl, timeoutMs, lang);
      if (!result.response.ok) {
        /** @type {Error & {code?: string}} */
        const httpErr = new Error(i18n.t('api.serverHttpError', lang, { status: result.response.status }));
        httpErr.code = 'api-http';
        throw httpErr;
      }
      data = result.data;
    } catch (e) {
      // Errors already meant for the user keep their language-independent code.
      if (e && typeof e.code === 'string' && e.code.startsWith('api-')) throw e;
      /** @type {Error & {code?: string}} */
      const badJson = new Error(i18n.t('api.serverBadJson', lang));
      badJson.code = 'api-bad-json';
      throw badJson;
    }
    pages++;
    if (kind === 'graylog') {
      const reported = Number(data?.total);
      if (Number.isFinite(reported)) total = reported;
    } else {
      const rawTotal = typeof data?.hits?.total === 'object' ? data.hits.total.value : data?.hits?.total;
      if (rawTotal != null && Number.isFinite(Number(rawTotal))) total = Number(rawTotal);
    }
    const pageLines = kind === 'graylog' ? extractGraylogLines(data)
      : kind === 'loki' ? extractLokiLines(data)
        : extractWazuhIndexerLines(data);
    if (!pageLines.length) break;
    lines.push(...pageLines.slice(0, max - lines.length));
    offset += pageLines.length;
    onProgress({ pages, loaded: lines.length, limit: max });
    // Loki has no offset paging - one page per fetch.
    if (kind === 'loki') break;
    if (pageLines.length < size) break;
    if (total !== null && total > 0 && offset >= total) break;
  }
  return { lines, pages, total };
}

const SEVERITY_RANK = { info: 0, notice: 1, warning: 2, critical: 3 };

/**
 * @param {import('./parser.js').LogEvent[]} events
 * @param {string} mode
 * @returns {import('./parser.js').LogEvent[]}
 */
function sortEvents(events, mode) {
  if (mode === 'severity') {
    return [...events].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  }
  if (mode === 'newest' || mode === 'oldest') {
    const oldestFirst = mode === 'oldest';
    return events
      .map((ev, index) => {
        const parsed = ev.time ? Date.parse(ev.time) : NaN;
        const missing = oldestFirst ? Infinity : -Infinity;
        return { ev, index, t: Number.isNaN(parsed) ? missing : parsed };
      })
      .sort((a, b) => (b.t !== a.t ? (oldestFirst ? a.t - b.t : b.t - a.t) : a.index - b.index))
      .map((entry) => entry.ev);
  }
  return events;
}

/**
 * @param {import('./parser.js').LogEvent[]} events
 * @returns {{total: number, important: number, bySeverity: {info: number, notice: number, warning: number, critical: number}}}
 */
function summarize(events) {
  const bySeverity = { info: 0, notice: 0, warning: 0, critical: 0 };
  for (const ev of events) bySeverity[ev.severity]++;
  return {
    total: events.length,
    important: bySeverity.warning + bySeverity.critical,
    bySeverity,
  };
}

/**
 * Polish plural form: 1 -> one, 2-4 (except 12-14) -> few, otherwise many.
 * @param {number} n
 * @param {string} one
 * @param {string} few
 * @param {string} many
 * @returns {string}
 */
function pluralPL(n, one, few, many) {
  if (n === 1) return one;
  const mod10 = n % 10;
  const mod100 = n % 100;
  if (mod10 >= 2 && mod10 <= 4 && !(mod100 >= 12 && mod100 <= 14)) return few;
  return many;
}

/**
 * @param {string} theme
 * @returns {'light'|'dark'}
 */
const THEMES = ['light', 'dark', 'system', 'high-contrast'];

/**
 * Pick the theme choice: a saved known value wins, otherwise the system setting.
 * @param {string|null|undefined} saved
 * @param {boolean} prefersDark
 * @returns {string}
 */
function initialTheme(saved, prefersDark) {
  if (THEMES.includes(saved)) return saved;
  return prefersDark ? 'dark' : 'light';
}

/**
 * Effective theme painted on the page ("system" follows the OS).
 * @param {string} choice
 * @param {boolean} prefersDark
 * @returns {string}
 */
function resolveTheme(choice, prefersDark) {
  if (choice === 'system') return prefersDark ? 'dark' : 'light';
  return THEMES.includes(choice) ? choice : 'light';
}

function systemPrefersDark() {
  return typeof window.matchMedia === 'function' && window.matchMedia('(prefers-color-scheme: dark)').matches;
}

const THEME_KEY = 'theme';

function applyTheme(choice) {
  document.documentElement.dataset.theme = resolveTheme(choice, systemPrefersDark());
  const select = document.getElementById('theme-select');
  if (select) select.value = THEMES.includes(choice) ? choice : 'light';
}

function initTheme() {
  let saved = null;
  try {
    saved = localStorage.getItem(THEME_KEY);
  } catch (e) { /* storage may be blocked - keep default */ }
  applyTheme(initialTheme(saved, systemPrefersDark()));
  const themeSelect = document.getElementById('theme-select');
  themeSelect.addEventListener('change', (e) => {
    applyTheme(e.target.value);
    try {
      localStorage.setItem(THEME_KEY, e.target.value);
    } catch (err) { /* ignore */ }
  });
  // While "system" is chosen, follow OS changes live.
  if (typeof window.matchMedia === 'function') {
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => {
      if (themeSelect.value === 'system') applyTheme('system');
    });
  }
  document.getElementById('lang-select').addEventListener('change', (e) => {
    uiLang = e.target.value;
    // Static texts first - refresh() then rewrites the dynamic ones.
    i18n.applyStaticTranslations(uiLang);
    document.documentElement.lang = uiLang;
    document.title = i18n.t('app.title', uiLang);
    const themeSelect = document.getElementById('theme-select');
    if (themeSelect) applyTheme(themeSelect.value || 'light');
    const textarea = document.getElementById('log-input');
    defaultInputPlaceholder = i18n.t('input.placeholder', uiLang);
    if (hiddenLargeText !== null) textarea.placeholder = largeInputNote(hiddenLargeText, uiLang);
    else if (!textarea.value) textarea.placeholder = defaultInputPlaceholder;
    renderMaskingPanel();
    applyAIProviderDefaults(document.getElementById('ai-provider').value || AI_DEFAULTS.provider, false);
    if (summaryController) {
      document.getElementById('ai-summary-btn').textContent = i18n.t('common.cancel', uiLang);
    }
    if (questionController) {
      document.getElementById('ai-question-btn').textContent = i18n.t('common.cancel', uiLang);
    }
    renderQuestionHistory();
    refresh();
  });
}

// ---------------------------------------------------------------------------
// DOM layer - only runs in the browser.
// ---------------------------------------------------------------------------

const CONFIDENCE_LABELS = { certain: 'pewne', likely: 'prawdopodobne', unknown: 'nierozpoznane' };
const CONFIDENCE_LABELS_EN = { certain: 'certain', likely: 'likely', unknown: 'unrecognized' };

let uiLang = 'pl';

let allEvents = [];
let unparsedLines = [];
let visibleGroups = [];
let lastVisibleEvents = [];
/** Events of the comparison log, or null when not comparing. */
let compareEvents = null;
/** @type {{grouped: boolean, lang: string, groups: Array<object>}|null} */
let compareGroupsCache = null;
/** @type {ReturnType<typeof parseSearchQuery>['tokens']} */
let lastQueryTokens = [];
let apiController = null;
let lastTranslatedText = null;
const aiAnswers = new Map();
// In-flight AI explanations survive a re-render (scrolling virtualizes cards):
// partial text per answer key and the controller to cancel it.
const aiStreamText = new Map();
const aiStreamControllers = new Map();
let aiQuestionHistory = [];
const activeAIControllers = new Set();
let aiAnswersGeneration = 0;
let summaryRequestId = 0;
let editingRuleIndex = -1;

const SEARCH_DEBOUNCE_MS = 150;
const UNPARSED_BATCH = 50;
const LARGE_TEXT_CHARS = 1000000;
let searchDebounceTimer = null;
let viewCache = null;
let analysisCache = null;
let lastRenderedAnalysis = null;
let lastStatsKey = null;
let lastRenderedMaskingKey = null;
let unparsedState = { lines: null, rules: null, rulesKey: null, maskingKey: null, rendered: 0 };
let rulesPanelKey = null;
let chipsKey = null;
let maskingSettings = null;
let masker = null;
let hiddenLargeText = null;
let defaultInputPlaceholder = '';
const headlineCache = new WeakMap();

/**
 * Select the text of a node so it can be copied with Ctrl+C.
 * @param {Node} node
 */
function selectNodeContents(node) {
  const selection = window.getSelection();
  if (!selection) return;
  const range = document.createRange();
  range.selectNodeContents(node);
  selection.removeAllRanges();
  selection.addRange(range);
}

/**
 * Append text to a node, wrapping search matches in <mark>.
 * @param {HTMLElement} parent
 * @param {string} text
 * @param {Array<{negated: boolean, field: string|null, needle: string, regex: RegExp|null}>} tokens
 */
function appendHighlighted(parent, text, tokens) {
  for (const segment of highlightSegments(text, tokens)) {
    if (segment.match) parent.append(createElement('mark', null, segment.text));
    else parent.append(document.createTextNode(segment.text));
  }
}

function createElement(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/**
 * Put text into the input field. Logs above LARGE_TEXT_CHARS stay in memory and only a short
 * note is shown, because laying out megabytes of text in a textarea stalls the browser for seconds.
 * @param {string} text
 */
function showInputText(text) {
  const textarea = document.getElementById('log-input');
  if (text.length > LARGE_TEXT_CHARS) {
    hiddenLargeText = text;
    textarea.value = '';
    textarea.placeholder = largeInputNote(text, uiLang);
    textarea.readOnly = true;
  } else {
    hiddenLargeText = null;
    textarea.placeholder = defaultInputPlaceholder;
    textarea.value = text;
    textarea.readOnly = false;
  }
}

function resetInputField() {
  const textarea = document.getElementById('log-input');
  hiddenLargeText = null;
  textarea.value = '';
  textarea.placeholder = defaultInputPlaceholder;
  textarea.readOnly = false;
}

function renderGroupCard(group) {
  const first = group.items[0];
  const explanation = explainEvent(first, uiLang);
  const labels = uiLang === 'en' ? severityLabelsEn : severityLabels;
  const confidenceLabels = uiLang === 'en' ? CONFIDENCE_LABELS_EN : CONFIDENCE_LABELS;
  const masker = currentMasker();
  const mask = (value) => masker.mask(String(value ?? ''));
  const card = createElement('article', `event-card severity--${group.severity}`);

  const top = createElement('div', 'event-card__top');
  top.append(createElement('span', `severity-badge severity-badge--${group.severity}`, labels[group.severity]));
  const headlineEl = createElement('h3', 'event-headline');
  appendHighlighted(headlineEl, mask(group.headline), lastQueryTokens);
  top.append(headlineEl);
  if (group.items.length > 1) top.append(createElement('span', 'group-count', `×${group.items.length}`));
  top.append(createElement('span', `confidence confidence--${explanation.confidence}`, confidenceLabels[explanation.confidence]));
  card.append(top);

  const detailEl = createElement('p', 'event-detail');
  appendHighlighted(detailEl, mask(explanation.detail), lastQueryTokens);
  card.append(detailEl);

  if (explanation.risk) {
    const riskEl = createElement('p', 'event-risk');
    riskEl.append(
      createElement('b', null, `${i18n.t('risk.label', uiLang)}: `),
      document.createTextNode(`${explanation.risk.label} (${explanation.risk.rank}/${explanation.risk.max})`),
    );
    card.append(riskEl);
  }
  if (explanation.advice) {
    const adviceEl = createElement('p', 'event-advice');
    adviceEl.append(
      createElement('b', null, `${i18n.t('advice.label', uiLang)}: `),
      document.createTextNode(mask(explanation.advice)),
    );
    card.append(adviceEl);
  }

  if (explanation.facts.length) {
    const facts = createElement('div', 'event-facts');
    for (const fact of explanation.facts) {
      const span = createElement('span', 'fact');
      span.append(createElement('b', null, `${fact.label}: `), document.createTextNode(mask(fact.value)));
      // Pivot: host toggles its chip, IP/user become a field in the search box.
      if (fact.key === 'host' || fact.key === 'ip' || fact.key === 'user') {
        span.classList.add('fact--filter');
        span.title = i18n.t('card.factHint', uiLang);
        span.addEventListener('click', () => {
          if (fact.key === 'host') {
            toggleIn(filterState.hosts, fact.value);
          } else {
            const query = document.getElementById('query');
            const token = `${fact.key}:"${fact.value}"`;
            query.value = query.value.trim() ? `${query.value.trim()} ${token}` : token;
            refresh();
          }
        });
      }
      facts.append(span);
    }
    card.append(facts);
  }

  const details = createElement('details', 'event-raw');
  details.append(createElement('summary', null, group.items.length > 1
    ? i18n.t('card.showDetailsCount', uiLang, { count: group.items.length, word: i18n.plural(uiLang, group.items.length, DETAIL_FORMS) })
    : i18n.t('card.showDetails', uiLang)));
  // The raw lines are the heaviest part of a card - build them only when the
  // details are opened for the first time.
  details.addEventListener('toggle', () => {
    if (!details.open || details.dataset.filled) return;
    details.dataset.filled = '1';
    const shown = group.items.slice(0, 50);
    for (const item of shown) {
      const rawLine = createElement('pre');
      appendHighlighted(rawLine, mask(item.raw), lastQueryTokens);
      rawLine.title = i18n.t('card.selectHint', uiLang);
      rawLine.addEventListener('click', () => selectNodeContents(rawLine));
      details.append(rawLine);
    }
    if (group.items.length > shown.length) {
      details.append(createElement('p', 'group-more', i18n.t('card.moreItems', uiLang, { count: group.items.length - shown.length })));
    }
    const extraKeys = group.items.length === 1 ? Object.keys(first.extra) : [];
    if (extraKeys.length) {
      const list = createElement('ul', 'event-extra');
      for (const key of extraKeys) {
        list.append(createElement('li', null, `${key}: ${mask(first.extra[key])}`));
      }
      details.append(list);
    }
  });
  card.append(details);

  const aiEnabled = document.getElementById('ai-enabled');
  if (aiEnabled && aiEnabled.checked) {
    const answerKey = aiAnswerKey(first);
    const stored = aiAnswers.get(answerKey);
    const streaming = aiStreamText.get(answerKey);
    if (stored) {
      card.append(createElement('p', 'ai-explanation', `${i18n.t('ai.answerPrefix', uiLang)}${masker.mask(stored)}`));
    } else if (streaming !== undefined) {
      // The card was re-rendered while the answer was still streaming.
      const streamEl = createElement('p', 'ai-explanation', `${i18n.t('ai.answerPrefix', uiLang)}${masker.mask(streaming)}`);
      // Encoded key: safe inside a selector, so later deltas can repaint it.
      streamEl.dataset.aiStream = encodeURIComponent(answerKey);
      card.append(streamEl);
      const cancel = createElement('button', 'ai-button ai-button--cancel', i18n.t('common.cancel', uiLang));
      cancel.addEventListener('click', () => {
        const running = aiStreamControllers.get(answerKey);
        if (running) running.abort();
      });
      card.append(cancel);
    } else {
      card.append(createAIButton(first, explanation, card, answerKey));
    }
  }

  return card;
}

function aiAnswerKey(event) {
  return `${uiLang}\n${currentMasker().key}\n${event.raw}`;
}

function invalidateAIResults() {
  aiAnswersGeneration++;
  aiAnswers.clear();
  aiQuestionHistory = [];
  renderQuestionHistory();
  for (const controller of activeAIControllers) controller.abort();
  activeAIControllers.clear();
  for (const controller of aiStreamControllers.values()) controller.abort();
  aiStreamControllers.clear();
  aiStreamText.clear();
  if (questionController) {
    questionController.abort();
    questionController = null;
  }
  const questionResult = document.getElementById('ai-question-result');
  if (questionResult) {
    questionResult.textContent = '';
    questionResult.classList.remove('ai-error');
  }
  resetAISummary();
}

function renderQuestionHistory() {
  const list = document.getElementById('ai-question-history');
  if (!list) return;
  list.textContent = '';
  const masker = currentMasker();
  for (const entry of aiQuestionHistory) {
    const item = createElement('div', 'ai-history-item');
    item.append(createElement('b', null, `${i18n.t('ai.questionLabel', uiLang)} `), document.createTextNode(entry.question));
    item.append(document.createElement('br'));
    item.append(document.createTextNode(masker.mask(entry.answer)));
    list.append(item);
  }
  const clear = document.getElementById('ai-history-clear');
  if (clear) clear.hidden = aiQuestionHistory.length === 0;
}

function resetAISummary() {
  summaryRequestId++;
  const result = document.getElementById('ai-summary-result');
  if (!result) return;
  result.textContent = '';
  result.classList.remove('ai-error');
}

function applyAIProviderDefaults(providerId, overwrite = false) {
  const provider = AI_PROVIDERS[providerId] || AI_PROVIDERS[AI_DEFAULTS.provider];
  const endpointEl = document.getElementById('ai-endpoint');
  const modelEl = document.getElementById('ai-model');
  endpointEl.placeholder = i18n.t('ai.endpointPlaceholder', uiLang, { value: provider.defaultEndpoint });
  modelEl.placeholder = i18n.t('ai.modelPlaceholder', uiLang, { value: provider.defaultModel });
  if (overwrite || !endpointEl.value.trim()) endpointEl.value = provider.defaultEndpoint;
  if (overwrite || !modelEl.value.trim()) modelEl.value = provider.defaultModel;
}

/**
 * True when the global offline fuse is on - no request may leave the app.
 * @returns {boolean}
 */
function networkOffline() {
  const el = document.getElementById('network-off');
  return Boolean(el && el.checked);
}

function aiConfigFromForm() {
  if (networkOffline()) throw new Error(i18n.t('network.blocked', uiLang));
  const providerId = document.getElementById('ai-provider').value || AI_DEFAULTS.provider;
  applyAIProviderDefaults(providerId, false);
  const endpoint = document.getElementById('ai-endpoint').value.trim();
  const allowHttpEl = document.getElementById('ai-allow-http');
  if (httpBlocked(endpoint, allowHttpEl && allowHttpEl.checked)) {
    throw new Error(i18n.t('ai.httpBlocked', uiLang));
  }
  const checked = (id) => {
    const el = document.getElementById(id);
    return Boolean(el && el.checked);
  };
  const blockKey = aiEgressBlock({
    blocked: checked('ai-block'),
    localOnly: checked('ai-local-only'),
    requireMasking: checked('ai-require-masking'),
    maskingEnabled: currentMasker().enabled,
    endpoint,
  });
  if (blockKey) throw new Error(i18n.t(blockKey, uiLang));
  return {
    provider: providerId,
    endpoint,
    model: document.getElementById('ai-model').value.trim(),
    apiKey: document.getElementById('ai-key').value || undefined,
    lang: uiLang,
    maskText: currentMasker().mask,
  };
}

function createAIButton(event, explanation, card, answerKey) {
  const button = createElement('button', 'ai-button', i18n.t('ai.explain', uiLang));
  let controller = null;
  button.addEventListener('click', async () => {
    if (controller) {
      controller.abort();
      return;
    }
    controller = new AbortController();
    activeAIControllers.add(controller);
    const generation = aiAnswersGeneration;
    aiStreamControllers.set(answerKey, controller);
    aiStreamText.set(answerKey, '');
    button.textContent = i18n.t('common.cancel', uiLang);
    button.classList.add('ai-button--cancel');
    const answerEl = createElement('p', 'ai-explanation', i18n.t('ai.answerPrefix', uiLang));
    const answerText = document.createElement('span');
    answerEl.append(answerText);
    card.append(answerEl);
    let streamed = '';
    try {
      const attackCount = aiAttackFindings(`${event.raw ?? ''}\n${explanation.headline ?? ''}`).length;
      if (attackCount) throw new Error(i18n.t('ai.attackBlocked', uiLang, { count: attackCount }));
      if (!confirmAISend(aiConfigFromForm().endpoint)) {
        answerEl.remove();
        button.textContent = i18n.t('ai.explain', uiLang);
        button.classList.remove('ai-button--cancel');
        return;
      }
      const answer = await explainWithAI(event, explanation, {
        ...aiConfigFromForm(),
        signal: controller.signal,
        onDelta: (delta) => {
          if (generation !== aiAnswersGeneration) return;
          streamed += delta;
          aiStreamText.set(answerKey, streamed);
          // A fresh masker per snapshot keeps placeholder numbering consistent;
          // masking partial text with the shared masker could pollute it.
          const snapshot = maskApi.createMasker(maskingSettings || loadMaskingSettings(), uiLang);
          const painted = snapshot.mask(streamed);
          answerText.textContent = painted;
          // The original card may be detached after a re-render - repaint the
          // visible copy so the answer keeps growing on screen.
          for (const el of document.querySelectorAll(`[data-ai-stream="${encodeURIComponent(answerKey)}"]`)) {
            el.textContent = `${i18n.t('ai.answerPrefix', uiLang)}${painted}`;
          }
        },
      });
      if (generation !== aiAnswersGeneration) return;
      aiAnswers.set(answerKey, answer);
      const oldError = card.querySelector('.ai-error');
      if (oldError) oldError.remove();
      answerText.textContent = currentMasker().mask(answer);
      button.remove();
    } catch (err) {
      if (generation !== aiAnswersGeneration) return;
      answerEl.remove();
      const oldError = card.querySelector('.ai-error');
      if (oldError) oldError.remove();
      card.append(createElement('p', 'ai-error', i18n.t('ai.errorPrefix', uiLang, { message: err.message })));
      button.textContent = i18n.t('ai.explain', uiLang);
      button.classList.remove('ai-button--cancel');
    } finally {
      aiStreamControllers.delete(answerKey);
      aiStreamText.delete(answerKey);
      activeAIControllers.delete(controller);
      controller = null;
      // The card may have been re-rendered (virtualized list) while the answer
      // streamed into a detached element - repaint it with the final result.
      if (!card.isConnected) refresh();
    }
  });
  return button;
}

/**
 * Prefix offsets of the list items: measured heights where known, an estimate
 * elsewhere.
 * @param {Map<number, number>} measured
 * @param {number} count
 * @param {number} [estimate]
 * @returns {number[]}
 */
function computeOffsets(measured, count, estimate = 120) {
  const offsets = new Array(count + 1);
  offsets[0] = 0;
  for (let i = 0; i < count; i++) {
    offsets[i + 1] = offsets[i] + (measured.get(i) ?? estimate);
  }
  return offsets;
}

/**
 * Index range intersecting the viewport (with overscan), from prefix offsets.
 * @param {number[]} offsets
 * @param {number} scrollTop
 * @param {number} viewportHeight
 * @param {number} [overscan]
 * @returns {{start: number, end: number}}
 */
function visibleRange(offsets, scrollTop, viewportHeight, overscan = 0) {
  const count = offsets.length - 1;
  if (count <= 0) return { start: 0, end: 0 };
  const top = Math.max(0, scrollTop - overscan);
  const bottom = scrollTop + viewportHeight + overscan;
  let lo = 0;
  let hi = count - 1;
  let start = count - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (offsets[mid + 1] > top) {
      start = mid;
      hi = mid - 1;
    } else {
      lo = mid + 1;
    }
  }
  let end = start;
  while (end < count && offsets[end] < bottom) end++;
  return { start, end };
}

const LIST_OVERSCAN_PX = 600;

/** @type {{groups: Array<any>, measured: Map<number, number>, offsets: number[]|null, start: number, end: number}|null} */
let listState = null;

function listOffsets() {
  if (!listState.offsets) {
    const measured = listState.measured;
    let estimate = 120;
    if (measured.size) {
      let total = 0;
      for (const height of measured.values()) total += height;
      estimate = Math.max(40, Math.round(total / measured.size));
    }
    listState.offsets = computeOffsets(measured, listState.groups.length, estimate);
  }
  return listState.offsets;
}

function updateListSpacers(offsets) {
  const top = document.getElementById('list-top-spacer');
  const bottom = document.getElementById('list-bottom-spacer');
  if (top) top.style.height = `${offsets[listState.start]}px`;
  if (bottom) bottom.style.height = `${Math.max(0, offsets[offsets.length - 1] - offsets[listState.end])}px`;
}

/**
 * Render only the cards around the viewport (the list can hold any number of
 * groups without growing the DOM).
 * @param {boolean} [force]
 */
function renderListWindow(force = false) {
  if (!listState) return;
  const holder = document.getElementById('list-window');
  if (!holder) return;
  // Offsets are relative to the list, the scroll position to the page -
  // subtract the list's document position first.
  const results = document.getElementById('results');
  const listTop = results ? results.getBoundingClientRect().top + window.scrollY : 0;
  const listScroll = Math.max(0, window.scrollY - listTop);
  const range = visibleRange(listOffsets(), listScroll, window.innerHeight || 800, LIST_OVERSCAN_PX);
  if (!force && range.start === listState.start && range.end === listState.end) return;
  listState.start = range.start;
  listState.end = range.end;
  holder.textContent = '';
  for (let i = range.start; i < range.end; i++) holder.append(renderGroupCard(listState.groups[i]));
  updateListSpacers(listOffsets());
  // Measure once after layout, then correct the offsets with real heights.
  let changed = false;
  for (let i = 0; i < holder.children.length; i++) {
    const height = holder.children[i].offsetHeight;
    if (height && listState.measured.get(range.start + i) !== height) {
      listState.measured.set(range.start + i, height);
      changed = true;
    }
  }
  if (changed) {
    listState.offsets = null;
    updateListSpacers(listOffsets());
  }
}

function resetList(groups) {
  listState = { groups, measured: new Map(), offsets: null, start: -1, end: -1 };
  renderListWindow(true);
}

let displayGroups = [];

function renderResults(groups) {
  visibleGroups = groups;
  const results = document.getElementById('results');
  results.replaceChildren();
  const compare = currentCompareGroups();
  if (compare) {
    // Comparison mode shows only what is new in the current log.
    displayGroups = diffGroups(compare, groups).added;
  } else {
    displayGroups = groups;
  }
  if (!displayGroups.length && allEvents.length) {
    results.append(createElement('p', 'results-empty', compare
      ? i18n.t('compare.noNew', uiLang)
      : i18n.t('results.empty', uiLang)));
  }
  const top = createElement('div', 'list-spacer');
  top.id = 'list-top-spacer';
  const holder = createElement('div', 'list-window');
  holder.id = 'list-window';
  const bottom = createElement('div', 'list-spacer');
  bottom.id = 'list-bottom-spacer';
  results.append(top, holder, bottom);
  resetList(displayGroups);
  const exportActions = document.getElementById('export-actions');
  if (exportActions) exportActions.hidden = groups.length === 0;
}

/**
 * Apply a search edit that is still inside the debounce window, so exports
 * never contain results from before the last keystroke.
 */
function flushPendingRefresh() {
  if (searchDebounceTimer !== null) refresh();
}

/**
 * Ask before writing an unmasked export to disk - it may contain secrets.
 * @returns {boolean}
 */
function confirmExport() {
  if (currentMasker().enabled) {
    const status = document.getElementById('export-status');
    if (status) status.textContent = '';
    return true;
  }
  const blockEl = document.getElementById('block-unmasked-export');
  if (blockEl && blockEl.checked) {
    const status = document.getElementById('export-status');
    if (status) status.textContent = i18n.t('export.blockedBySwitch', uiLang);
    return false;
  }
  return window.confirm(i18n.t('export.unmaskedConfirm', uiLang));
}

function exportMarkdown() {
  flushPendingRefresh();
  if (!visibleGroups.length) return;
  if (!confirmExport()) return;
  const masker = currentMasker();
  const incidents = getAnalysis(currentView()).incidents;
  const hiddenFindings = currentHiddenFindings();
  const md = buildMarkdownReport(visibleGroups, explainEvent, { maskText: masker.mask, masked: masker.enabled, lang: uiLang, incidents, hiddenFindings });
  const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'raport-logow.md';
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function exportCsv() {
  flushPendingRefresh();
  if (!visibleGroups.length) return;
  if (!confirmExport()) return;
  const masker = currentMasker();
  const csv = buildCsvReport(visibleGroups, explainEvent, { maskText: masker.mask, lang: uiLang });
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'raport-logow.csv';
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function exportJson() {
  flushPendingRefresh();
  if (!visibleGroups.length) return;
  if (!confirmExport()) return;
  const masker = currentMasker();
  const json = buildJsonReport(visibleGroups, explainEvent, { maskText: masker.mask, lang: uiLang });
  const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'raport-logow.json';
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function exportHtml() {
  flushPendingRefresh();
  if (!visibleGroups.length) return;
  if (!confirmExport()) return;
  const masker = currentMasker();
  const html = buildHtmlReport(visibleGroups, explainEvent, { maskText: masker.mask, lang: uiLang });
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'raport-logow.html';
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function exportRawLines() {
  flushPendingRefresh();
  if (!lastVisibleEvents.length) return;
  if (!confirmExport()) return;
  const masker = currentMasker();
  const text = buildRawLinesExport(lastVisibleEvents, masker.mask);
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'przefiltrowane-linie.log';
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

/**
 * Content of the print/PDF report as plain item descriptors.
 * @param {{counts: {total: number}, incidents: Array<{headline: string, detail: string}>}} analysis
 * @param {Array<{headline: string, items: import('./parser.js').LogEvent[]}>} groups
 * @param {(event: import('./parser.js').LogEvent, lang?: string) => {detail: string, facts: Array<{label: string, value: string}>, risk?: any, advice?: string}} explain
 * @param {{lang?: string, maskText?: (text: string) => string, hiddenFindings?: Array<{line: number, kind: string, detail: string, snippet: string}>}} [options]
 * @returns {Array<{tag: string, className?: string, text: string}>}
 */
function printReportItems(analysis, groups, explain, options = {}) {
  const lang = options.lang === 'en' ? 'en' : 'pl';
  const mask = typeof options.maskText === 'function' ? options.maskText : (text) => text;
  const labels = reportLabels(lang === 'en');
  const items = [];
  items.push({ tag: 'h2', text: labels.title });
  items.push({ tag: 'p', text: labels.counts(analysis.counts.total, groups.length) });
  const hiddenFindings = Array.isArray(options.hiddenFindings) ? options.hiddenFindings : [];
  if (hiddenFindings.length) {
    items.push({ tag: 'h3', text: labels.hidden(hiddenFindings.length) });
    for (const finding of hiddenFindings.slice(0, 20)) {
      items.push({ tag: 'p', className: 'print-facts', text: hiddenFindingText(finding, lang, mask) });
    }
  }
  const incidents = analysis.incidents || [];
  if (incidents.length) {
    items.push({ tag: 'h3', text: labels.incidents(incidents.length) });
    for (const incident of incidents) {
      const text = incidentText(incident, lang);
      items.push({ tag: 'p', className: 'print-facts', text: `${mask(text.headline)} - ${mask(text.detail)}` });
    }
  }
  for (const group of groups) {
    const explanation = explain(group.items[0], lang);
    items.push({ tag: 'h3', text: maskedHeadlineWithCount(group.headline, group.items.length, mask) });
    items.push({ tag: 'p', text: mask(explanation.detail) });
    const meta = [
      explanation.risk ? `${labels.risk}: ${explanation.risk.label} (${explanation.risk.rank}/${explanation.risk.max})` : '',
      explanation.advice ? `${labels.advice}: ${mask(explanation.advice)}` : '',
    ].filter(Boolean).join(' · ');
    if (meta) items.push({ tag: 'p', className: 'print-facts', text: meta });
    if (explanation.facts.length) {
      items.push({
        tag: 'p',
        className: 'print-facts',
        text: explanation.facts.map((fact) => `${fact.label}: ${mask(fact.value)}`).join(' · '),
      });
    }
  }
  return items;
}

function exportIncidents() {
  flushPendingRefresh();
  const incidents = getAnalysis(currentView()).incidents;
  if (!incidents.length) return;
  if (!confirmExport()) return;
  const masker = currentMasker();
  const json = buildIncidentsJson(incidents, uiLang, masker.mask);
  const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'incydenty.json';
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function fillPrintReport() {
  const container = document.getElementById('print-report');
  container.replaceChildren();
  const masker = currentMasker();
  const items = printReportItems(getAnalysis(currentView()), visibleGroups, explainEvent, {
    lang: uiLang,
    maskText: masker.mask,
    hiddenFindings: currentHiddenFindings(),
  });
  for (const item of items) container.append(createElement(item.tag, item.className, item.text));
}

function printReport() {
  flushPendingRefresh();
  if (!confirmExport()) return;
  fillPrintReport();
  window.print();
}

function currentView() {
  const rules = loadCustomRules();
  const rulesKey = JSON.stringify(rules);
  if (viewCache && viewCache.eventsRef === allEvents && viewCache.unparsedRef === unparsedLines && viewCache.rulesKey === rulesKey) {
    return viewCache.view;
  }
  const converted = applyCustomRules(unparsedLines, rules);
  const combined = converted.events.length ? allEvents.concat(converted.events) : allEvents;
  const events = annotateWithCustomRules(combined, rules);
  const view = { events, remainingUnparsed: converted.remaining, rules, rulesKey };
  viewCache = { eventsRef: allEvents, unparsedRef: unparsedLines, rulesKey, view };
  return view;
}

function getAnalysis(view) {
  if (analysisCache && analysisCache.view === view) return analysisCache;
  const events = view.events;
  const chipHosts = [];
  const seenHosts = new Set();
  const chipSources = [];
  const seenSources = new Set();
  for (const ev of events) {
    if (chipHosts.length < 15 && ev.host && !seenHosts.has(ev.host)) {
      seenHosts.add(ev.host);
      chipHosts.push(ev.host);
    }
    if (ev.source && !seenSources.has(ev.source)) {
      seenSources.add(ev.source);
      chipSources.push(ev.source);
    }
  }
  analysisCache = {
    view,
    counts: summarize(events),
    incidents: detectIncidents(events),
    histogram: computeHistogram(events, 24),
    hosts: topHosts(events, 5),
    chipHosts,
    chipSources,
  };
  return analysisCache;
}

function headlineFor(event) {
  let entry = headlineCache.get(event);
  if (!entry) {
    entry = {};
    headlineCache.set(event, entry);
  }
  if (entry[uiLang] === undefined) entry[uiLang] = explainHeadline(event, uiLang);
  return entry[uiLang];
}

function scheduleQueryRefresh() {
  if (searchDebounceTimer !== null) clearTimeout(searchDebounceTimer);
  searchDebounceTimer = setTimeout(() => {
    searchDebounceTimer = null;
    refresh();
  }, SEARCH_DEBOUNCE_MS);
}

const filterState = { severities: [], hosts: [], sources: [], sort: 'original', fromMs: null, toMs: null, grouped: true };

function resetFilterState(state) {
  state.severities.length = 0;
  state.hosts.length = 0;
  state.sources.length = 0;
  state.sort = 'original';
  state.fromMs = null;
  state.toMs = null;
  state.grouped = true;
  return state;
}

function resetFilters() {
  resetFilterState(filterState);
  const queryEl = document.getElementById('query');
  if (queryEl) queryEl.value = '';
  const onlyImportantEl = document.getElementById('only-important');
  if (onlyImportantEl) onlyImportantEl.checked = false;
  const groupEl = document.getElementById('group-events');
  if (groupEl) groupEl.checked = true;
  const sortEl = document.getElementById('sort-select');
  if (sortEl) sortEl.value = 'original';
  const fromEl = document.getElementById('filter-from');
  if (fromEl) fromEl.value = '';
  const toEl = document.getElementById('filter-to');
  if (toEl) toEl.value = '';
}

function toggleIn(list, value) {
  const index = list.indexOf(value);
  if (index >= 0) list.splice(index, 1);
  else list.push(value);
  refresh();
}

function renderChips(analysis) {
  const container = document.getElementById('chips');
  if (!container) return;
  const masker = currentMasker();
  const severityChipLabels = uiLang === 'en' ? severityLabelsEn : severityLabels;
  const key = `${uiLang}\u0001${masker.key}\u0001${analysis.chipHosts.join('\u0000')}\u0001${analysis.chipSources.join('\u0000')}`;
  if (chipsKey === key && container.children.length) {
    // Same set of chips - only refresh the active highlight instead of rebuilding the DOM.
    const children = container.children;
    let i = 0;
    for (const sev of ['critical', 'warning', 'notice', 'info']) {
      children[i++].classList.toggle('chip--active', filterState.severities.includes(sev));
    }
    for (const host of analysis.chipHosts) {
      children[i++].classList.toggle('chip--active', filterState.hosts.includes(host));
    }
    for (const src of analysis.chipSources) {
      children[i++].classList.toggle('chip--active', filterState.sources.includes(src));
    }
    return;
  }
  chipsKey = key;
  container.replaceChildren();
  const addChip = (label, active, onToggle) => {
    const chip = createElement('button', `chip${active ? ' chip--active' : ''}`, label);
    chip.type = 'button';
    chip.addEventListener('click', onToggle);
    container.append(chip);
  };
  for (const sev of ['critical', 'warning', 'notice', 'info']) {
    addChip(severityChipLabels[sev], filterState.severities.includes(sev), () => toggleIn(filterState.severities, sev));
  }
  for (const host of analysis.chipHosts) {
    addChip(masker.mask(host), filterState.hosts.includes(host), () => toggleIn(filterState.hosts, host));
  }
  for (const src of analysis.chipSources) {
    addChip(src, filterState.sources.includes(src), () => toggleIn(filterState.sources, src));
  }
}

/**
 * Text of the summary bar: totals, plus how many events are shown when the
 * filters hide some, plus the remaining unparsed lines.
 * @param {{total: number, important: number}} counts
 * @param {number} [unparsedRemaining]
 * @param {number|null} [shown]
 * @returns {string}
 */
const DETAIL_FORMS = {
  pl: { one: 'szczegół', few: 'szczegóły', many: 'szczegółów' },
  en: { one: 'detail', other: 'details' },
};

const EVENT_FORMS = {
  pl: { one: 'zdarzenie', few: 'zdarzenia', many: 'zdarzeń' },
  en: { one: 'event', other: 'events' },
};

const UNPARSED_FORMS = {
  pl: { one: 'linia nierozpoznana', few: 'linie nierozpoznane', many: 'linii nierozpoznanych' },
  en: { one: 'unparsed line', other: 'unparsed lines' },
};

const IMPORTANT_FORMS = {
  pl: { one: 'wymaga uwagi', few: 'wymagają uwagi', many: 'wymaga uwagi' },
  en: { one: 'needs attention', other: 'need attention' },
};

function summaryCountsText(counts, unparsedRemaining = 0, shown = null, lang = 'pl') {
  const parts = [
    `${counts.total} ${i18n.plural(lang, counts.total, EVENT_FORMS)}`,
    `${counts.important} ${i18n.plural(lang, counts.important, IMPORTANT_FORMS)}`,
  ];
  if (shown !== null && shown !== counts.total) {
    parts.push(i18n.t('summary.shown', lang, { shown, total: counts.total }));
  }
  if (unparsedRemaining) {
    parts.push(`${unparsedRemaining} ${i18n.plural(lang, unparsedRemaining, UNPARSED_FORMS)}`);
  }
  return parts.join(' · ');
}

function updateSummary(events, unparsedRemaining, counts = summarize(events), shown = null) {
  const summary = document.getElementById('summary');
  document.getElementById('summary-counts').textContent = summaryCountsText(counts, unparsedRemaining, shown, uiLang);
  summary.hidden = events.length === 0 && unparsedRemaining === 0;
}

function appendUnparsedBatch(lines, rules) {
  const list = document.getElementById('unparsed-list');
  const oldMore = document.getElementById('unparsed-more-btn');
  if (oldMore) oldMore.remove();
  const masker = currentMasker();
  const end = Math.min(lines.length, unparsedState.rendered + UNPARSED_BATCH);
  for (let idx = unparsedState.rendered; idx < end; idx++) {
    const line = lines[idx];
    const item = createElement('li', 'unparsed-item');
    item.append(createElement('pre', 'unparsed-raw', masker.mask(line)));
    const form = createElement('div', 'unparsed-form');
    const input = document.createElement('input');
    input.type = 'text';
    input.placeholder = i18n.t('unparsed.explainPlaceholder', uiLang);
    input.setAttribute('aria-label', i18n.t('unparsed.explainAria', uiLang));
    const save = createElement('button', 'save-rule-btn', i18n.t('unparsed.saveRule', uiLang));
    save.addEventListener('click', () => {
      const headline = input.value.trim();
      if (!headline) return;
      saveCustomRules(rules.concat([{ match: line.trim().slice(0, 120), headline }]));
      setRulesStatus(i18n.t('unparsed.ruleAdded', uiLang));
      invalidateAIResults();
      refresh();
    });
    form.append(input, save);
    item.append(form);
    list.append(item);
  }
  unparsedState.rendered = end;
  if (end < lines.length) {
    const more = createElement('button', 'more-btn', i18n.t('unparsed.more', uiLang, { count: lines.length - end }));
    more.id = 'unparsed-more-btn';
    more.type = 'button';
    more.addEventListener('click', () => appendUnparsedBatch(lines, rules));
    list.after(more);
  }
}

function renderUnparsedSection(lines, rules) {
  const section = document.getElementById('unparsed-section');
  const list = document.getElementById('unparsed-list');
  section.hidden = lines.length === 0;
  const maskingKey = currentMasker().key;
  // The language is part of the key: switching it re-renders the section's
  // texts (accepted trade-off: a typed explanation is discarded, like in the
  // rules editor).
  const rulesKey = `${JSON.stringify(rules)}|${uiLang}`;
  if (unparsedNeedsRebuild(unparsedState, lines, rulesKey)) {
    const oldMore = document.getElementById('unparsed-more-btn');
    if (oldMore) oldMore.remove();
    list.replaceChildren();
    unparsedState = { lines, rules, rulesKey, maskingKey, rendered: 0 };
    if (lines.length) {
      document.getElementById('unparsed-title').textContent = i18n.t('unparsed.title', uiLang, { count: lines.length });
      appendUnparsedBatch(lines, rules);
    }
  } else if (unparsedState.maskingKey !== maskingKey) {
    // Only the display changed: update the visible raw lines in place so the
    // expanded batch and any typed explanations are kept.
    const mask = currentMasker().mask;
    list.querySelectorAll('.unparsed-raw').forEach((pre, index) => {
      if (lines[index] !== undefined) pre.textContent = mask(lines[index]);
    });
    unparsedState.maskingKey = maskingKey;
  }
}

function setRulesStatus(message, isError = false) {
  const status = document.getElementById('rules-status');
  if (!status) return;
  status.textContent = message;
  status.classList.toggle('rules-status--error', isError);
}

function renderRulesPanel(rules) {
  const rulesList = document.getElementById('custom-rules-list');
  if (!rulesList) return;
  if (editingRuleIndex >= rules.length) editingRuleIndex = -1;
  rulesList.replaceChildren();

  const heading = document.getElementById('rules-summary');
  if (heading) heading.textContent = i18n.t('rules.summary', uiLang, { count: rules.length });
  const exportBtn = document.getElementById('export-rules-btn');
  if (exportBtn) exportBtn.disabled = rules.length === 0;

  if (!rules.length) {
    rulesList.append(createElement('p', 'rules-empty', i18n.t('rules.empty', uiLang)));
    return;
  }

  rules.forEach((rule, index) => {
    if (index === editingRuleIndex) {
      rulesList.append(renderRuleEditor(rule, index, rules));
      return;
    }
    const chip = createElement('span', 'custom-rule-chip');
    chip.append(createElement('b', null, rule.headline));
    chip.append(document.createTextNode(` ← "${rule.match}" `));
    const edit = createElement('button', 'custom-rule-edit-btn', i18n.t('rules.editShort', uiLang));
    edit.type = 'button';
    edit.title = i18n.t('rules.edit', uiLang);
    edit.addEventListener('click', () => {
      editingRuleIndex = index;
      refresh();
    });
    const remove = createElement('button', 'custom-rule-delete', '×');
    remove.type = 'button';
    remove.title = i18n.t('rules.delete', uiLang);
    remove.setAttribute('aria-label', i18n.t('rules.delete', uiLang));
    remove.addEventListener('click', () => {
      editingRuleIndex = -1;
      saveCustomRules(rules.filter((r) => r !== rule));
      setRulesStatus(i18n.t('rules.deleted', uiLang));
      invalidateAIResults();
      refresh();
    });
    chip.append(edit, remove);
    rulesList.append(chip);
  });
}

function renderRuleEditor(rule, index, rules) {
  const form = createElement('div', 'custom-rule-edit');

  const matchLabel = createElement('label', null, i18n.t('rules.matchLabel', uiLang));
  const matchInput = document.createElement('input');
  matchInput.type = 'text';
  matchInput.className = 'rule-match-input';
  matchInput.value = rule.match;
  matchInput.maxLength = MAX_RULE_MATCH_LENGTH;
  matchLabel.append(matchInput);

  const headlineLabel = createElement('label', null, i18n.t('rules.headlineLabel', uiLang));
  const headlineInput = document.createElement('input');
  headlineInput.type = 'text';
  headlineInput.className = 'rule-headline-input';
  headlineInput.value = rule.headline;
  headlineInput.maxLength = MAX_RULE_HEADLINE_LENGTH;
  headlineLabel.append(headlineInput);

  const actions = createElement('div', 'custom-rule-edit-actions');
  const save = createElement('button', 'save-rule-btn', i18n.t('rules.save', uiLang));
  save.type = 'button';
  const cancel = createElement('button', 'cancel-rule-btn', i18n.t('common.cancel', uiLang));
  cancel.type = 'button';
  const error = createElement('span', 'rule-edit-error');

  save.addEventListener('click', () => {
    const match = matchInput.value.trim();
    const headline = headlineInput.value.trim();
    if (!match || !headline) {
      error.textContent = i18n.t('rules.fillBoth', uiLang);
      return;
    }
    const duplicate = rules.some((r, i) => i !== index && r.match.toLowerCase() === match.toLowerCase());
    if (duplicate) {
      error.textContent = i18n.t('rules.duplicate', uiLang);
      return;
    }
    const next = rules.slice();
    next[index] = { match, headline };
    saveCustomRules(next);
    editingRuleIndex = -1;
    invalidateAIResults();
    setRulesStatus(i18n.t('rules.saved', uiLang));
    refresh();
  });

  cancel.addEventListener('click', () => {
    editingRuleIndex = -1;
    refresh();
  });

  actions.append(save, cancel, error);
  form.append(matchLabel, headlineLabel, actions);
  return form;
}

function exportCustomRules(rules) {
  if (!rules.length) return;
  const blob = new Blob([serializeCustomRules(rules)], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'reguly-wyjasnien.json';
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function importCustomRulesFile(file) {
  const reader = new FileReader();
  reader.onload = () => {
    try {
      const imported = parseCustomRulesFile(String(reader.result));
      const merged = mergeCustomRules(loadCustomRules(), imported);
      saveCustomRules(merged.rules);
      editingRuleIndex = -1;
      invalidateAIResults();
      refresh();
      setRulesStatus(i18n.t('rules.importOk', uiLang, { added: merged.added, updated: merged.updated }));
    } catch (err) {
      setRulesStatus(i18n.t('rules.importFailed', uiLang, { message: err.message }), true);
    }
  };
  reader.onerror = () => setRulesStatus(i18n.t('rules.fileFailed', uiLang, { name: file.name }), true);
  reader.readAsText(file);
}

function renderStats(analysis) {
  const section = document.getElementById('stats');
  const timeChart = document.getElementById('chart-time');
  const hostChart = document.getElementById('chart-hosts');
  timeChart.replaceChildren();
  hostChart.replaceChildren();

  const { buckets, min, max, bucketMs } = analysis.histogram;
  const hosts = analysis.hosts;
  if (!buckets.length && !hosts.length) {
    section.hidden = true;
    return;
  }
  section.hidden = false;

  if (buckets.length) {
    const maxCount = Math.max(...buckets);
    const bars = createElement('div', 'bars');
    for (let i = 0; i < buckets.length; i++) {
      const count = buckets[i];
      const bar = createElement('div', 'bar');
      bar.style.height = `${maxCount ? Math.round((count / maxCount) * 100) : 0}%`;
      const label = `${count} ${i18n.plural(uiLang, count, EVENT_FORMS)}`;
      const range = bucketTimeRange(min, bucketMs, i, buckets.length, max);
      if (min === max) {
        bar.title = `${formatTime(min, uiLang)} · ${label}`;
      } else {
        bar.title = `${formatTime(range.fromMs, uiLang)} – ${formatTime(range.toMs, uiLang)} · ${label}`;
      }
      bar.title += i18n.t('stats.clickHint', uiLang);
      bar.dataset.fromMs = String(range.fromMs);
      bar.dataset.toMs = String(range.toMs);
      bar.setAttribute('role', 'button');
      bar.tabIndex = 0;
      bar.setAttribute('aria-label', bar.title);
      const applyRange = () => {
        filterState.fromMs = range.fromMs;
        filterState.toMs = range.toMs;
        const fromEl = document.getElementById('filter-from');
        const toEl = document.getElementById('filter-to');
        if (fromEl) fromEl.value = toDateTimeLocalValue(new Date(range.fromMs));
        if (toEl) toEl.value = toDateTimeLocalValue(new Date(range.toMs));
        refresh();
      };
      bar.addEventListener('click', applyRange);
      bar.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          applyRange();
        }
      });
      bars.append(bar);
    }
    timeChart.append(bars);
    const axis = createElement('div', 'time-axis');
    axis.append(createElement('span', null, formatTimeShort(min, uiLang)));
    axis.append(createElement('span', null, formatTimeShort(max, uiLang)));
    timeChart.append(axis);
  }

  const maxHost = hosts.length ? hosts[0].count : 1;
  const masker = currentMasker();
  for (const { host, count } of hosts) {
    const row = createElement('div', 'host-row');
    const barWrap = createElement('div', 'host-bar-wrap');
    const bar = createElement('div', 'host-bar');
    bar.style.width = `${Math.round((count / maxHost) * 100)}%`;
    barWrap.append(bar);
    row.append(createElement('span', 'host-name', masker.mask(host)), barWrap, createElement('span', 'host-count', String(count)));
    hostChart.append(row);
  }
}

function renderIncidents(incidents) {
  const section = document.getElementById('incidents');
  if (!section) return;
  section.replaceChildren();
  if (!incidents.length) {
    section.hidden = true;
    return;
  }
  section.hidden = false;
  const masker = currentMasker();
  for (const inc of incidents) {
    const text = incidentText(inc, uiLang);
    const item = createElement('div', `incident incident--${inc.severity}`);
    item.append(createElement('b', null, masker.mask(text.headline)));
    item.append(document.createTextNode(` ${masker.mask(text.detail)}`));
    section.append(item);
  }
}

function updateQueryError(query) {
  const errorEl = document.getElementById('query-error');
  const input = document.getElementById('query');
  if (!errorEl) return;
  const { errors } = parseSearchQuery(query, uiLang);
  if (errors.length) {
    errorEl.hidden = false;
    errorEl.textContent = i18n.t('search.errorPrefix', uiLang, { errors: errors.map((e) => `${e.raw} (${e.message})`).join('; ') });
    if (input) {
      input.classList.add('query-input--error');
      input.setAttribute('aria-invalid', 'true');
    }
  } else {
    errorEl.hidden = true;
    errorEl.textContent = '';
    if (input) {
      input.classList.remove('query-input--error');
      input.removeAttribute('aria-invalid');
    }
  }
}

function currentCompareGroups() {
  if (!compareEvents) return null;
  if (!compareGroupsCache || compareGroupsCache.grouped !== filterState.grouped || compareGroupsCache.lang !== uiLang) {
    compareGroupsCache = {
      grouped: filterState.grouped,
      lang: uiLang,
      groups: buildEventGroups(compareEvents, (ev) => ({ headline: headlineFor(ev) }), filterState.grouped),
    };
  }
  return compareGroupsCache.groups;
}

let hiddenScanCache = { text: null, findings: [] };

/**
 * Hidden-content findings of the last translated log (cached per text).
 * @returns {Array<{line: number, kind: string, detail: string, snippet: string}>}
 */
function currentHiddenFindings() {
  const textarea = document.getElementById('log-input');
  const text = resolveInputText(hiddenLargeText, textarea ? textarea.value : '');
  if (hiddenScanCache.text === text) return hiddenScanCache.findings;
  hiddenScanCache = { text, findings: auditLogForSocialEngineering(text), counts: countSensitiveCategories(text) };
  return hiddenScanCache.findings;
}

/**
 * @returns {{secrets: number, tokens: number, emails: number, ips: number, cards: number, pesel: number, iban: number}}
 */
function currentSensitiveCounts() {
  currentHiddenFindings();
  return hiddenScanCache.counts;
}

let hiddenScanTimer = null;

const AUDIT_MASK_SETTINGS = Object.freeze({
  enabled: true, secrets: true, tokens: true, emails: true, ips: true, cards: true, pesel: true, iban: true,
});
const AUDIT_PLACEHOLDER_KINDS = {
  'HASŁO': 'secrets', TOKEN: 'tokens', 'E-MAIL': 'emails', IP: 'ips', KARTY: 'cards', PESEL: 'pesel', IBAN: 'iban',
};

/**
 * Inventory of sensitive values in a text (GDPR view): one masker with every
 * category on, then count the distinct placeholders per kind.
 * @param {string} text
 * @returns {{secrets: number, tokens: number, emails: number, ips: number, cards: number, pesel: number, iban: number}}
 */
function countSensitiveCategories(text) {
  const counts = { secrets: 0, tokens: 0, emails: 0, ips: 0, cards: 0, pesel: 0, iban: 0 };
  const input = String(text ?? '');
  if (!input) return counts;
  const masker = maskApi.createMasker({ ...AUDIT_MASK_SETTINGS }, 'pl');
  const masked = masker.mask(input);
  const seen = new Set();
  for (const match of masked.matchAll(/\[([^\]\n]+)-(\d+)\]/g)) {
    const kind = AUDIT_PLACEHOLDER_KINDS[match[1]];
    if (!kind) continue;
    const key = `${kind}:${match[2]}`;
    if (seen.has(key)) continue;
    seen.add(key);
    counts[kind]++;
  }
  return counts;
}

/** Scan shortly after typing/pasting, not on every keystroke. */
function scheduleHiddenScan() {
  if (hiddenScanTimer !== null) clearTimeout(hiddenScanTimer);
  hiddenScanTimer = setTimeout(() => {
    hiddenScanTimer = null;
    renderHiddenWarning();
  }, 350);
}

/**
 * One finding as a readable, masked line.
 * @param {{line: number, kind: string, detail: string, snippet: string, category?: string}} finding
 * @param {string} [lang]
 * @param {(text: string) => string} [maskText]
 * @returns {string}
 */
function hiddenFindingText(finding, lang = 'pl', maskText = (text) => text) {
  let detail;
  if (finding.kind === 'unicode') detail = i18n.t('hidden.unicode', lang, { name: finding.detail });
  else if (finding.category && finding.category !== 'hidden') detail = i18n.t(`soceng.detail.${finding.detail}`, lang);
  else detail = i18n.t(`hidden.detail.${finding.detail}`, lang);
  const where = i18n.t('hidden.line', lang, { line: finding.line });
  return `${where} - ${detail}: ${maskText(finding.snippet)}`;
}

function renderHiddenWarning() {
  const section = document.getElementById('hidden-warning');
  if (!section) return;
  const findings = currentHiddenFindings();
  const counts = currentSensitiveCounts();
  const present = Object.entries(counts).filter(([, n]) => n > 0);
  section.hidden = findings.length === 0 && present.length === 0;
  section.textContent = '';
  if (section.hidden) return;
  const masker = currentMasker();
  if (findings.length) {
    section.append(createElement('h2', null, i18n.t('hidden.title', uiLang, { count: findings.length })));
    section.append(createElement('p', null, i18n.t('hidden.hint', uiLang)));
  }
  if (present.length) {
    const list = present.map(([kind, n]) => `${i18n.t(`audit.kind.${kind}`, uiLang)} ${n}`).join(' · ');
    section.append(createElement('p', null, i18n.t('audit.inventory', uiLang, { list })));
    const settings = maskingSettings || loadMaskingSettings();
    const uncovered = present.filter(([kind]) => !(settings.enabled && settings[kind]));
    if (uncovered.length) {
      const missing = uncovered.map(([kind, n]) => `${i18n.t(`audit.kind.${kind}`, uiLang)} ${n}`).join(', ');
      section.append(createElement('p', 'audit-uncovered', i18n.t('audit.uncovered', uiLang, { list: missing })));
    }
  }
  if (!findings.length) return;
  const list = document.createElement('ul');
  const shown = findings.slice(0, 20);
  for (const finding of shown) {
    list.append(createElement('li', null, hiddenFindingText(finding, uiLang, masker.mask)));
  }
  if (findings.length > shown.length) {
    list.append(createElement('li', null, i18n.t('hidden.more', uiLang, { count: findings.length - shown.length })));
  }
  section.append(list);
}

function renderCompareBanner(events) {
  const banner = document.getElementById('compare-banner');
  if (!banner) return;
  const compare = currentCompareGroups();
  if (!compare) {
    banner.hidden = true;
    banner.textContent = '';
    return;
  }
  const mainGroups = buildEventGroups(events, (ev) => ({ headline: headlineFor(ev) }), filterState.grouped);
  const diff = diffGroups(compare, mainGroups);
  banner.hidden = false;
  banner.textContent = '';
  banner.append(createElement('span', null, i18n.t('compare.summary', uiLang, {
    added: diff.added.length,
    removed: diff.removed.length,
    common: diff.common,
  })));
  const clear = createElement('button', 'more-btn', i18n.t('compare.clear', uiLang));
  clear.type = 'button';
  clear.addEventListener('click', () => {
    compareEvents = null;
    compareGroupsCache = null;
    refresh();
  });
  banner.append(clear);
}

function highlightChartRange() {
  const fromMs = filterState.fromMs;
  const toMs = filterState.toMs;
  for (const bar of document.querySelectorAll('#chart-time .bar')) {
    const el = /** @type {HTMLElement} */ (bar);
    const barFrom = Number(el.dataset.fromMs);
    const barTo = Number(el.dataset.toMs);
    if (!Number.isFinite(barFrom) || !Number.isFinite(barTo)) continue;
    el.classList.toggle('bar--dimmed', barOutsideRange(barFrom, barTo, fromMs, toMs));
  }
}

function refresh() {
  if (searchDebounceTimer !== null) {
    clearTimeout(searchDebounceTimer);
    searchDebounceTimer = null;
  }
  const view = currentView();
  const analysis = getAnalysis(view);
  const maskKey = currentMasker().key;
  const onlyImportantEl = document.getElementById('only-important');
  const queryEl = document.getElementById('query');
  const aiEnabledEl = document.getElementById('ai-enabled');
  const aiOn = aiEnabledEl ? aiEnabledEl.checked : false;
  document.getElementById('ai-summary-btn').hidden = !aiOn;
  document.getElementById('ai-summary-box').hidden = !aiOn;
  const queryValue = queryEl ? queryEl.value : '';
  updateQueryError(queryValue);
  const filtered = filterEvents(view.events, {
    onlyImportant: onlyImportantEl ? onlyImportantEl.checked : false,
    query: queryValue,
    severities: filterState.severities,
    hosts: filterState.hosts,
    sources: filterState.sources,
    fromMs: filterState.fromMs,
    toMs: filterState.toMs,
  });
  const sorted = sortEvents(filtered, filterState.sort);
  lastVisibleEvents = sorted;
  lastQueryTokens = parseSearchQuery(queryValue).tokens;
  renderResults(buildEventGroups(sorted, (ev) => ({ headline: headlineFor(ev) }), filterState.grouped));
  // Whole-file analysis only changes when the loaded log or rules change - skip DOM work on filter edits.
  if (analysis !== lastRenderedAnalysis || maskKey !== lastRenderedMaskingKey) {
    renderIncidents(analysis.incidents);
    renderUnparsedSection(view.remainingUnparsed, view.rules);
    lastRenderedAnalysis = analysis;
    lastRenderedMaskingKey = maskKey;
    lastStatsKey = null;
  }
  if (maskKey !== lastStatsKey) {
    renderStats(analysis);
    lastStatsKey = maskKey;
  }
  // The rules panel depends only on saved rules and the inline editor state - keep typed edits
  // in the editor intact when the search box triggers a refresh.
  const rulesPanelViewKey = `${view.rulesKey}|${editingRuleIndex}|${uiLang}`;
  if (rulesPanelKey !== rulesPanelViewKey) {
    renderRulesPanel(view.rules);
    rulesPanelKey = rulesPanelViewKey;
  }
  renderChips(analysis);
  renderCompareBanner(view.events);
  renderHiddenWarning();
  const incidentsButton = document.getElementById('export-incidents');
  if (incidentsButton) incidentsButton.hidden = getAnalysis(view).incidents.length === 0;
  highlightChartRange();
  updateSummary(view.events, view.remainingUnparsed.length, analysis.counts, filtered.length);
}

let translating = false;
let pendingTranslate = false;
let translateGeneration = 0;

async function translateInput() {
  if (translating) {
    // A newer request supersedes the running parse: bump the generation so the
    // running one discards its result, and run again when it finishes.
    translateGeneration++;
    pendingTranslate = true;
    return;
  }
  translating = true;
  const generation = ++translateGeneration;
  try {
    const textarea = document.getElementById('log-input');
    let text = resolveInputText(hiddenLargeText, textarea.value);
    if (hiddenLargeText === null && text.length > LARGE_TEXT_CHARS) {
      // A huge pasted log is moved out of the textarea so later renders do not relayout it.
      showInputText(text);
      text = hiddenLargeText;
    }
    // Big inputs are parsed in chunks so the page stays responsive.
    const parsed = text.length > LARGE_TEXT_CHARS
      ? await parseLogTextChunked(text)
      : parseLogText(text);
    if (generation !== translateGeneration) return; // superseded meanwhile
    allEvents = parsed.events;
    unparsedLines = parsed.unparsed;
    if (text !== lastTranslatedText) {
      lastTranslatedText = text;
      invalidateAIResults();
      resetMasker();
    }
    refresh();
  } finally {
    translating = false;
    if (pendingTranslate) {
      pendingTranslate = false;
      translateInput();
    }
  }
}

function readFileIntoTextarea(file) {
  const status = document.getElementById('file-status');
  const lower = file.name.toLowerCase();
  const tooBig = checkLogSize(file.size, MAX_LOG_FILE_BYTES, uiLang);
  if (tooBig) {
    if (status) status.textContent = tooBig;
    return;
  }

  if (lower.endsWith('.gz') || lower.endsWith('.zip')) {
    const reader = new FileReader();
    reader.onload = async () => {
      try {
        let text;
        if (lower.endsWith('.gz')) {
          text = await gunzipText(/** @type {ArrayBuffer} */ (reader.result), MAX_LOG_FILE_BYTES, uiLang);
          if (looksBinary(text)) {
            throw new Error(i18n.t('input.binaryArchive', uiLang));
          }
        } else {
          const entries = await extractZipEntries(/** @type {ArrayBuffer} */ (reader.result), uiLang);
          if (!entries.length) throw new Error(i18n.t('input.zipNoText', uiLang));
          text = entries.map((entry) => entry.text).join('\n');
        }
        const tooBigAfter = checkLogSize(text.length, MAX_LOG_FILE_BYTES, uiLang);
        if (tooBigAfter) {
          status.textContent = i18n.t('input.archiveFailed', uiLang, { message: tooBigAfter });
          return;
        }
        showInputText(text);
        translateInput();
        status.textContent = i18n.t('input.archiveLoaded', uiLang, { name: file.name });
      } catch (err) {
        status.textContent = i18n.t('input.archiveFailed', uiLang, { message: err.message });
      }
    };
    reader.onerror = () => {
      status.textContent = i18n.t('input.fileFailed', uiLang, { name: file.name });
    };
    reader.readAsArrayBuffer(file);
    return;
  }

  const reader = new FileReader();
  reader.onload = () => {
    showInputText(String(reader.result));
    translateInput();
    if (status) status.textContent = i18n.t('input.fileLoaded', uiLang, { name: file.name });
  };
  reader.onerror = () => {
    if (status) status.textContent = i18n.t('input.fileFailed', uiLang, { name: file.name });
  };
  reader.readAsText(file);
}

let summaryController = null;
let questionController = null;

function initAISummary() {
  const button = document.getElementById('ai-summary-btn');
  button.addEventListener('click', async () => {
    if (summaryController) {
      summaryController.abort();
      return;
    }
    if (!visibleGroups.length) return;
    const masker = currentMasker();
    let maskingNote = i18n.t(masker.enabled ? 'ai.confirmMasked' : 'ai.confirmUnmasked', uiLang);
    const endpoint = document.getElementById('ai-endpoint').value.trim()
      || (AI_PROVIDERS[document.getElementById('ai-provider').value] || AI_PROVIDERS[AI_DEFAULTS.provider]).defaultEndpoint;
    if (!isLocalEndpoint(endpoint)) {
      maskingNote += ' ' + i18n.t('ai.confirmRemote', uiLang, { host: new URL(endpoint).host });
    }
    const pin = aiPinWarning(endpoint, uiLang);
    const digestText = visibleGroups.map((group) => `${group.headline}\n${group.items[0]?.raw ?? ''}`).join('\n');
    const attackCount = aiAttackFindings(digestText).length;
    if (attackCount) {
      const resultEl = document.getElementById('ai-summary-result');
      resultEl.textContent = i18n.t('ai.attackBlocked', uiLang, { count: attackCount });
      resultEl.classList.add('ai-error');
      return;
    }
    const confirmed = window.confirm([pin, i18n.t('ai.confirm', uiLang, { masking: maskingNote })].filter(Boolean).join(' '));
    if (!confirmed) return;
    approveAIHost(endpoint);
    const result = document.getElementById('ai-summary-result');
    const requestId = ++summaryRequestId;
    const controller = new AbortController();
    summaryController = controller;
    button.textContent = i18n.t('common.cancel', uiLang);
    result.textContent = i18n.t('ai.summaryRunning', uiLang);
    result.classList.remove('ai-error');
    let streamed = '';
    try {
      const incidentLines = getAnalysis(currentView()).incidents.map((incident) => {
        const text = incidentText(incident, uiLang);
        return `${masker.mask(text.headline)} - ${masker.mask(text.detail)}`;
      });
      const answer = await summarizeWithAI(visibleGroups, {
        ...aiConfigFromForm(),
        incidentLines,
        signal: controller.signal,
        onDelta: (delta) => {
          if (requestId !== summaryRequestId) return;
          streamed += delta;
          // Fresh masker per snapshot keeps placeholder numbering consistent.
          const snapshot = maskApi.createMasker(maskingSettings || loadMaskingSettings(), uiLang);
          result.textContent = snapshot.mask(streamed);
        },
      });
      if (requestId === summaryRequestId) result.textContent = currentMasker().mask(answer);
    } catch (err) {
      if (requestId === summaryRequestId) {
        result.textContent = err && err.code === 'ai-cancelled'
          ? i18n.t('ai.summaryCancelled', uiLang)
          : i18n.t('ai.errorPrefix', uiLang, { message: err.message });
        result.classList.add('ai-error');
      }
    } finally {
      if (summaryController === controller) summaryController = null;
      button.textContent = i18n.t('ai.summary', uiLang);
    }
  });

  const askButton = document.getElementById('ai-question-btn');
  const askInput = document.getElementById('ai-question');
  const askResult = document.getElementById('ai-question-result');
  const ask = async () => {
    if (questionController) {
      questionController.abort();
      return;
    }
    const question = askInput.value.trim();
    if (!question || !visibleGroups.length) return;
    const endpoint = document.getElementById('ai-endpoint').value.trim()
      || (AI_PROVIDERS[document.getElementById('ai-provider').value] || AI_PROVIDERS[AI_DEFAULTS.provider]).defaultEndpoint;
    const attackCount = aiAttackFindings(`${question}\n${visibleGroups.map((group) => group.items[0]?.raw ?? '').join('\n')}`).length;
    if (attackCount) {
      askResult.textContent = i18n.t('ai.attackBlocked', uiLang, { count: attackCount });
      askResult.classList.add('ai-error');
      return;
    }
    if (!confirmAISend(endpoint)) return;
    const controller = new AbortController();
    questionController = controller;
    const generation = aiAnswersGeneration;
    askButton.textContent = i18n.t('common.cancel', uiLang);
    askResult.textContent = i18n.t('ai.summaryRunning', uiLang);
    askResult.classList.remove('ai-error');
    const masker = currentMasker();
    const incidentLines = getAnalysis(currentView()).incidents.map((incident) => {
      const text = incidentText(incident, uiLang);
      return `${masker.mask(text.headline)} - ${masker.mask(text.detail)}`;
    });
    let streamed = '';
    try {
      const answer = await askAboutLogs(visibleGroups, question, {
        ...aiConfigFromForm(),
        incidentLines,
        signal: controller.signal,
        onDelta: (delta) => {
          if (generation !== aiAnswersGeneration) return;
          streamed += delta;
          const snapshot = maskApi.createMasker(maskingSettings || loadMaskingSettings(), uiLang);
          askResult.textContent = snapshot.mask(streamed);
        },
      });
      if (generation !== aiAnswersGeneration) return;
      askResult.textContent = currentMasker().mask(answer);
      aiQuestionHistory = addQuestionToHistory(aiQuestionHistory, question, answer);
      renderQuestionHistory();
    } catch (err) {
      if (generation !== aiAnswersGeneration) return;
      askResult.textContent = err && err.code === 'ai-cancelled'
        ? i18n.t('ai.questionCancelled', uiLang)
        : i18n.t('ai.errorPrefix', uiLang, { message: err.message });
      askResult.classList.add('ai-error');
    } finally {
      if (questionController === controller) questionController = null;
      askButton.textContent = i18n.t('ai.questionButton', uiLang);
    }
  };
  askButton.addEventListener('click', ask);
  document.getElementById('ai-payload-btn').addEventListener('click', (e) => {
    const pre = document.getElementById('ai-payload');
    if (!pre) return;
    if (!pre.hidden) {
      pre.hidden = true;
      e.target.textContent = i18n.t('ai.showPayload', uiLang);
      return;
    }
    const masker = currentMasker();
    const incidentLines = getAnalysis(currentView()).incidents.map((incident) => {
      const text = incidentText(incident, uiLang);
      return `${masker.mask(text.headline)} - ${masker.mask(text.detail)}`;
    });
    const question = document.getElementById('ai-question')?.value.trim() || '';
    const messages = buildSummaryMessages(visibleGroups, uiLang, masker.mask, incidentLines, question);
    pre.textContent = messages.map((m) => `[${m.role}]\n${m.content}`).join('\n\n');
    pre.hidden = false;
    e.target.textContent = i18n.t('ai.hidePayload', uiLang);
  });
  document.getElementById('ai-history-clear').addEventListener('click', () => {
    aiQuestionHistory = [];
    renderQuestionHistory();
  });
  askInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      ask();
    }
  });
}

function toDateTimeLocalValue(date) {
  const pad = (n) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function updateAiHttpWarning() {
  const warning = document.getElementById('ai-http-warning');
  if (!warning) return;
  const insecure = isInsecureApiUrl(document.getElementById('ai-endpoint').value.trim());
  warning.hidden = !insecure;
  const allow = document.getElementById('ai-allow-http-label');
  if (allow) allow.hidden = !insecure;
  if (!insecure) {
    const box = document.getElementById('ai-allow-http');
    if (box) box.checked = false;
  }
}

function updateApiHttpWarning() {
  const warning = document.getElementById('api-http-warning');
  if (!warning) return;
  const insecure = isInsecureApiUrl(document.getElementById('api-url').value.trim());
  warning.hidden = !insecure;
  const allow = document.getElementById('api-allow-http-label');
  if (allow) allow.hidden = !insecure;
  if (!insecure) {
    const box = document.getElementById('api-allow-http');
    if (box) box.checked = false;
  }
}

async function fetchFromApi() {
  const kind = document.getElementById('api-kind').value;
  const base = document.getElementById('api-url').value.trim().replace(/\/+$/, '');
  const user = document.getElementById('api-user').value;
  const pass = document.getElementById('api-pass').value;
  const limit = Math.max(1, Math.min(10000, Math.floor(Number(document.getElementById('api-limit').value)) || 100));
  const status = document.getElementById('api-status');
  const button = document.getElementById('api-fetch');
  if (networkOffline()) {
    status.textContent = i18n.t('network.blocked', uiLang);
    return;
  }
  if (!base) {
    status.textContent = i18n.t('api.needAddress', uiLang);
    return;
  }
  const allowHttpEl = document.getElementById('api-allow-http');
  if (httpBlocked(base, allowHttpEl && allowHttpEl.checked)) {
    status.textContent = i18n.t('api.httpBlocked', uiLang);
    return;
  }
  let range;
  try {
    range = resolveApiTimeRange(
      document.getElementById('api-range').value,
      document.getElementById('api-from').value,
      document.getElementById('api-to').value,
      Date.now(),
      uiLang,
    );
  } catch (err) {
    status.textContent = err.message + '.';
    return;
  }
  button.disabled = true;
  status.textContent = i18n.t('api.fetching', uiLang);
  const controller = new AbortController();
  apiController = controller;
  const cancelButton = document.getElementById('api-cancel');
  if (cancelButton) cancelButton.hidden = false;
  try {
    const result = await fetchApiLogs({
      kind,
      base,
      user,
      pass,
      limit,
      range,
      lang: uiLang,
      query: document.getElementById('api-query').value,
      onProgress: ({ loaded, limit: max }) => {
        status.textContent = i18n.t('api.fetchingProgress', uiLang, { loaded, max });
      },
      signal: controller.signal,
    });
    if (!result.lines.length) {
      status.textContent = i18n.t('api.noLogs', uiLang);
      return;
    }
    showInputText(result.lines.join('\n'));
    translateInput();
    const pagesWord = i18n.plural(uiLang, result.pages, API_PAGE_FORMS);
    const pageInfo = result.pages > 1 ? i18n.t('api.pageInfo', uiLang, { pages: result.pages, pagesWord }) : '';
    const serverHasMore = result.total === null || result.total > result.lines.length;
    const limitInfo = result.lines.length >= limit && serverHasMore ? i18n.t('api.limitReached', uiLang) : '';
    const linesWord = i18n.plural(uiLang, result.lines.length, API_LINE_FORMS);
    status.textContent = i18n.t('api.fetched', uiLang, { lines: `${result.lines.length} ${linesWord}`, pages: pageInfo, limit: limitInfo });
  } catch (err) {
    if (err && err.code === 'api-cancelled') {
      status.textContent = i18n.t('api.cancelled', uiLang);
      return;
    }
    const localized = err && typeof err.code === 'string' && err.code.startsWith('api-');
    const suffix = localized ? '' : i18n.t('api.corsSuffix', uiLang);
    status.textContent = i18n.t('api.fetchFailed', uiLang, { message: err.message, suffix });
  } finally {
    apiController = null;
    if (cancelButton) cancelButton.hidden = true;
    button.disabled = false;
  }
}

function loadMaskingSettings() {
  try {
    const raw = localStorage.getItem(maskApi.MASKING_SETTINGS_KEY);
    return maskApi.sanitizeMaskingSettings(raw ? JSON.parse(raw) : null);
  } catch (e) {
    return maskApi.sanitizeMaskingSettings(null);
  }
}

function saveMaskingSettings(settings) {
  try {
    // Configuration only (category flags and capped custom regex patterns) -
    // never log content or API keys. CodeQL-style scanners flag any setItem;
    // this is a reviewed false positive (see SECURITY.md, CWE-312 entry).
    localStorage.setItem(maskApi.MASKING_SETTINGS_KEY, JSON.stringify(maskApi.sanitizeMaskingSettings(settings)));
  } catch (e) { /* storage may be blocked */ }
}

/**
 * Every masking category on - a one-click safe mode before sharing a report.
 * @param {*} settings
 * @returns {object}
 */
function maskAllCategories(settings) {
  const s = maskApi.sanitizeMaskingSettings(settings);
  return { ...s, enabled: true, secrets: true, tokens: true, emails: true, ips: true, cards: true };
}

const MASK_PATTERN_FORMS = {
  pl: { one: 'wzorzec', few: 'wzorce', many: 'wzorców' },
  en: { one: 'pattern', other: 'patterns' },
};

const LINE_FORMS = {
  pl: { one: 'linia', few: 'linie', many: 'linii' },
  en: { one: 'line', other: 'lines' },
};

const API_LINE_FORMS = {
  pl: { one: 'linię', few: 'linie', many: 'linii' },
  en: { one: 'line', other: 'lines' },
};

const API_PAGE_FORMS = {
  pl: { one: 'strona', few: 'strony', many: 'stron' },
  en: { one: 'page', other: 'pages' },
};

/**
 * Recompute the masking preview with a fresh masker.
 */
function updateMaskingPreview() {
  const input = document.getElementById('masking-preview');
  const result = document.getElementById('masking-preview-result');
  if (!input || !result) return;
  // Fresh masker: the preview must not consume placeholder numbers of the app.
  const previewMasker = maskApi.createMasker(maskingSettings || loadMaskingSettings(), uiLang);
  result.textContent = previewMasker.mask(input.value);
}

/**
 * @param {*} settings
 * @param {string} [lang]
 * @returns {string} summary shown in the masking panel header
 */
function maskingSummaryText(settings, lang = 'pl') {
  const s = maskApi.sanitizeMaskingSettings(settings);
  if (!s.enabled) return i18n.t('masking.summaryDisabled', lang);
  const parts = [];
  if (s.secrets) parts.push(i18n.t('masking.catSecrets', lang));
  if (s.tokens) parts.push(i18n.t('masking.catTokens', lang));
  if (s.emails) parts.push(i18n.t('masking.catEmails', lang));
  if (s.ips) parts.push(i18n.t('masking.catIps', lang));
  if (s.cards) parts.push(i18n.t('masking.catCards', lang));
  if (s.pesel) parts.push(i18n.t('masking.catPesel', lang));
  if (s.iban) parts.push(i18n.t('masking.catIban', lang));
  if (s.customPatterns.length) {
    parts.push(`${s.customPatterns.length} ${i18n.plural(lang, s.customPatterns.length, MASK_PATTERN_FORMS)}`);
  }
  if (!parts.length) return i18n.t('masking.summaryNoCategories', lang);
  return i18n.t('masking.summaryEnabled', lang, { list: parts.join(', ') });
}

function currentMasker() {
  if (!maskingSettings) maskingSettings = loadMaskingSettings();
  const key = `${maskApi.maskingSettingsKey(maskingSettings)}|${uiLang}`;
  if (!masker || masker.key !== key) masker = maskApi.createMasker(maskingSettings, uiLang);
  return masker;
}

function resetMasker() {
  masker = null;
}

function setMaskingStatus(message, isError = false) {
  const status = document.getElementById('masking-status');
  if (!status) return;
  status.textContent = message;
  status.classList.toggle('rules-status--error', isError);
}

const MASKING_CATEGORY_INPUTS = [
  ['secrets', 'masking-secrets'],
  ['tokens', 'masking-tokens'],
  ['emails', 'masking-emails'],
  ['ips', 'masking-ips'],
  ['cards', 'masking-cards'],
  ['pesel', 'masking-pesel'],
  ['iban', 'masking-iban'],
];

function renderMaskingPanel() {
  if (!maskingSettings) maskingSettings = loadMaskingSettings();
  const s = maskingSettings;
  const enabledEl = document.getElementById('masking-enabled');
  if (!enabledEl) return;
  enabledEl.checked = s.enabled;
  const maskAllBtn = document.getElementById('masking-all');
  if (maskAllBtn) {
    maskAllBtn.addEventListener('click', () => {
      commitMaskingSettings(maskAllCategories(maskingSettings), i18n.t('masking.allEnabled', uiLang));
    });
  }
  for (const [key, id] of MASKING_CATEGORY_INPUTS) {
    const el = document.getElementById(id);
    if (!el) continue;
    el.checked = s[key];
    el.disabled = !s.enabled;
  }
  const summary = document.getElementById('masking-summary');
  if (summary) summary.textContent = maskingSummaryText(s, uiLang);

  const list = document.getElementById('masking-patterns-list');
  if (list) {
    list.replaceChildren();
    if (!s.customPatterns.length) {
      list.append(createElement('p', 'rules-empty', i18n.t('masking.noPatterns', uiLang)));
    } else {
      s.customPatterns.forEach((entry, index) => {
        const chip = createElement('span', 'custom-rule-chip');
        chip.append(createElement('b', null, entry.label || i18n.t('masking.customLabel', uiLang)));
        chip.append(document.createTextNode(`: ${entry.pattern} `));
        const remove = createElement('button', 'custom-rule-delete', '×');
        remove.type = 'button';
        remove.title = i18n.t('masking.deletePattern', uiLang);
        remove.setAttribute('aria-label', i18n.t('masking.deletePattern', uiLang));
        remove.disabled = !s.enabled;
        remove.addEventListener('click', () => {
          const next = {
            ...maskingSettings,
            customPatterns: maskingSettings.customPatterns.filter((_, i) => i !== index),
          };
          commitMaskingSettings(next, i18n.t('masking.patternDeleted', uiLang));
        });
        chip.append(remove);
        list.append(chip);
      });
    }
  }

  const previewInput = document.getElementById('masking-preview');
  if (previewInput) previewInput.addEventListener('input', updateMaskingPreview);
  const patternInput = document.getElementById('masking-pattern');
  const labelInput = document.getElementById('masking-label');
  const addButton = document.getElementById('masking-add-pattern');
  if (patternInput) patternInput.disabled = !s.enabled;
  if (labelInput) labelInput.disabled = !s.enabled;
  if (addButton) addButton.disabled = !s.enabled;

  const note = document.getElementById('rules-mask-note');
  if (note) note.hidden = !s.enabled;
  updateMaskingPreview();
}

function commitMaskingSettings(next, message) {
  maskingSettings = maskApi.sanitizeMaskingSettings(next);
  saveMaskingSettings(maskingSettings);
  resetMasker();
  invalidateAIResults();
  renderMaskingPanel();
  refresh();
  setMaskingStatus(message || '');
}

function initMaskingPanel() {
  maskingSettings = loadMaskingSettings();
  const enabledEl = document.getElementById('masking-enabled');
  if (!enabledEl) return;
  enabledEl.addEventListener('change', () => {
    commitMaskingSettings(
      { ...maskingSettings, enabled: enabledEl.checked },
      enabledEl.checked ? i18n.t('masking.enabledOn', uiLang) : i18n.t('masking.enabledOff', uiLang),
    );
  });
  for (const [key, id] of MASKING_CATEGORY_INPUTS) {
    const el = document.getElementById(id);
    if (!el) continue;
    el.addEventListener('change', () => {
      commitMaskingSettings({ ...maskingSettings, [key]: el.checked }, i18n.t('masking.saved', uiLang));
    });
  }

  const patternInput = document.getElementById('masking-pattern');
  const labelInput = document.getElementById('masking-label');
  const addButton = document.getElementById('masking-add-pattern');
  const addPattern = () => {
    if (!maskingSettings.enabled) return;
    const pattern = patternInput.value.trim();
    const label = labelInput.value;
    if (!pattern) {
      setMaskingStatus(i18n.t('masking.needPattern', uiLang), true);
      return;
    }
    if (!maskApi.isValidMaskingPattern(pattern)) {
      setMaskingStatus(i18n.t(maskApi.hasNestedQuantifiers(pattern) ? 'masking.slowPattern' : 'masking.badPattern', uiLang), true);
      return;
    }
    if (maskingSettings.customPatterns.some((p) => p.pattern.toLowerCase() === pattern.toLowerCase())) {
      setMaskingStatus(i18n.t('masking.duplicatePattern', uiLang), true);
      return;
    }
    if (maskingSettings.customPatterns.length >= maskApi.MAX_CUSTOM_PATTERNS) {
      setMaskingStatus(i18n.t('masking.patternLimit', uiLang, { limit: maskApi.MAX_CUSTOM_PATTERNS }), true);
      return;
    }
    const next = {
      ...maskingSettings,
      customPatterns: maskingSettings.customPatterns.concat([{ pattern, label }]),
    };
    patternInput.value = '';
    labelInput.value = '';
    commitMaskingSettings(next, i18n.t('masking.patternAdded', uiLang));
  };
  if (addButton) addButton.addEventListener('click', addPattern);
  for (const input of [patternInput, labelInput]) {
    if (!input) continue;
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        addPattern();
      }
    });
  }
  renderMaskingPanel();
}

function init() {
  const textarea = document.getElementById('log-input');
  defaultInputPlaceholder = i18n.t('input.placeholder', uiLang);
  textarea.placeholder = defaultInputPlaceholder;
  initTheme();
  document.getElementById('translate-btn').addEventListener('click', translateInput);
  document.getElementById('compare-input').addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    e.target.value = '';
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      compareEvents = parseLogText(String(reader.result)).events;
      compareGroupsCache = null;
      refresh();
    };
    reader.readAsText(file);
  });
  textarea.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      translateInput();
    }
  });
  textarea.addEventListener('input', scheduleHiddenScan);
  textarea.addEventListener('input', () => {
    // Defensive: the textarea is read-only while a large log is hidden, but a
    // programmatic edit must not replace the loaded log either.
    if (hiddenLargeText !== null && textarea.value !== '') {
      textarea.value = '';
      textarea.placeholder = largeInputNote(hiddenLargeText, uiLang);
    }
  });
  // setTimeout, not requestAnimationFrame: rAF does not fire in a throttled
  // or background tab, which would leave the virtualized list blank.
  let scrollTimer = null;
  window.addEventListener('scroll', () => {
    if (scrollTimer !== null) return;
    scrollTimer = setTimeout(() => {
      scrollTimer = null;
      renderListWindow();
    }, 50);
  }, { passive: true });
  window.addEventListener('resize', () => renderListWindow(true));
  document.getElementById('query').addEventListener('input', scheduleQueryRefresh);
  document.getElementById('query').addEventListener('search', () => {
    if (searchDebounceTimer !== null) {
      clearTimeout(searchDebounceTimer);
      searchDebounceTimer = null;
    }
    refresh();
  });
  document.getElementById('network-off').addEventListener('change', (e) => {
    if (!e.target.checked) return;
    if (apiController) apiController.abort();
    if (summaryController) summaryController.abort();
    if (questionController) questionController.abort();
    for (const controller of activeAIControllers) controller.abort();
  });
  document.getElementById('only-important').addEventListener('change', refresh);
  const groupEl = document.getElementById('group-events');
  groupEl.addEventListener('change', () => {
    filterState.grouped = groupEl.checked;
    refresh();
  });
  document.getElementById('sort-select').addEventListener('change', (e) => {
    filterState.sort = e.target.value;
    refresh();
  });
  const fromEl = document.getElementById('filter-from');
  const toEl = document.getElementById('filter-to');
  const applyTimeRange = () => {
    const from = fromEl.value ? new Date(fromEl.value).getTime() : NaN;
    const to = toEl.value ? new Date(toEl.value).getTime() : NaN;
    filterState.fromMs = Number.isFinite(from) ? from : null;
    filterState.toMs = Number.isFinite(to) ? to : null;
    refresh();
  };
  fromEl.addEventListener('change', applyTimeRange);
  toEl.addEventListener('change', applyTimeRange);
  document.getElementById('filter-time-clear').addEventListener('click', () => {
    fromEl.value = '';
    toEl.value = '';
    filterState.fromMs = null;
    filterState.toMs = null;
    refresh();
  });
  const providerSelect = document.getElementById('ai-provider');
  for (const [id, provider] of Object.entries(AI_PROVIDERS)) {
    const option = document.createElement('option');
    option.value = id;
    option.textContent = provider.label;
    providerSelect.append(option);
  }
  providerSelect.addEventListener('change', () => {
    applyAIProviderDefaults(providerSelect.value, true);
  });
  applyAIProviderDefaults(providerSelect.value, true);
  document.getElementById('ai-enabled').addEventListener('change', refresh);
  initAISummary();
  const apiRange = document.getElementById('api-range');
  apiRange.addEventListener('change', () => {
    const custom = apiRange.value === 'custom';
    document.getElementById('api-custom-range').hidden = !custom;
    if (custom) {
      const toEl = document.getElementById('api-to');
      const fromEl = document.getElementById('api-from');
      const now = new Date();
      if (!toEl.value) toEl.value = toDateTimeLocalValue(now);
      if (!fromEl.value) fromEl.value = toDateTimeLocalValue(new Date(now.getTime() - 3600 * 1000));
    }
  });
  document.getElementById('api-url').addEventListener('input', updateApiHttpWarning);
  document.getElementById('ai-endpoint').addEventListener('input', updateAiHttpWarning);
  updateApiHttpWarning();
  document.getElementById('api-fetch').addEventListener('click', fetchFromApi);
  document.getElementById('api-cancel').addEventListener('click', () => {
    if (apiController) apiController.abort();
  });
  document.getElementById('export-md').addEventListener('click', exportMarkdown);
  document.getElementById('export-csv').addEventListener('click', exportCsv);
  document.getElementById('export-json').addEventListener('click', exportJson);
  document.getElementById('export-html').addEventListener('click', exportHtml);
  document.getElementById('export-raw').addEventListener('click', exportRawLines);
  document.getElementById('export-incidents').addEventListener('click', exportIncidents);
  document.getElementById('export-pdf').addEventListener('click', printReport);
  document.getElementById('export-rules-btn').addEventListener('click', () => {
    exportCustomRules(loadCustomRules());
  });
  document.getElementById('import-rules-input').addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (file) importCustomRulesFile(file);
    e.target.value = '';
  });
  document.getElementById('file-input').addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (file) readFileIntoTextarea(file);
    e.target.value = '';
  });
  document.getElementById('clear-btn').addEventListener('click', () => {
    // Discard results of a parse that may still be running.
    translateGeneration++;
    resetInputField();
    allEvents = [];
    unparsedLines = [];
    lastTranslatedText = '';
    invalidateAIResults();
    resetMasker();
    resetFilters();
    document.getElementById('file-status').textContent = '';
    document.getElementById('api-status').textContent = '';
    refresh();
  });
  textarea.addEventListener('dragover', (e) => {
    e.preventDefault();
    textarea.classList.add('dragging');
  });
  textarea.addEventListener('dragleave', () => textarea.classList.remove('dragging'));
  textarea.addEventListener('drop', (e) => {
    e.preventDefault();
    textarea.classList.remove('dragging');
    const file = e.dataTransfer.files[0];
    if (file) readFileIntoTextarea(file);
  });
  document.getElementById('clear-session-btn').addEventListener('click', () => {
    if (!window.confirm(i18n.t('footer.clearSessionConfirm', uiLang))) return;
    // Stop whatever is running, then drop every piece of in-memory session data.
    translateGeneration++;
    if (apiController) {
      apiController.abort();
      apiController = null;
    }
    if (summaryController) {
      summaryController.abort();
      summaryController = null;
    }
    if (questionController) {
      questionController.abort();
      questionController = null;
    }
    resetInputField();
    allEvents = [];
    unparsedLines = [];
    lastVisibleEvents = [];
    lastTranslatedText = '';
    compareEvents = null;
    compareGroupsCache = null;
    invalidateAIResults();
    resetMasker();
    resetFilters();
    const keyInput = document.getElementById('ai-key');
    if (keyInput) keyInput.value = '';
    const questionInput = document.getElementById('ai-question');
    if (questionInput) questionInput.value = '';
    document.getElementById('file-status').textContent = '';
    document.getElementById('api-status').textContent = '';
    refresh();
    document.getElementById('storage-status').textContent = i18n.t('footer.sessionCleared', uiLang);
  });
  document.getElementById('clear-storage-btn').addEventListener('click', () => {
    if (!window.confirm(i18n.t('footer.clearConfirm', uiLang))) return;
    for (const key of [THEME_KEY, CUSTOM_RULES_KEY, maskApi.MASKING_SETTINGS_KEY]) {
      try {
        localStorage.removeItem(key);
      } catch (e) { /* storage may be blocked */ }
    }
    maskingSettings = maskApi.sanitizeMaskingSettings(null);
    resetMasker();
    editingRuleIndex = -1;
    applyTheme('light');
    invalidateAIResults();
    refresh();
    renderMaskingPanel();
    document.getElementById('storage-status').textContent = i18n.t('footer.cleared', uiLang);
  });
  initMaskingPanel();
  refresh();
}

if (typeof document !== 'undefined') {
  init();
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { filterEvents, parseSearchQuery, summarize, pluralPL, resolveTheme, applyCustomRules, annotateWithCustomRules, groupEvents, sortEvents, buildMarkdownReport, buildCsvReport, buildJsonReport, buildHtmlReport, detectIncidents, extractGraylogLines, extractWazuhIndexerLines, basicAuth, formatBytes, checkLogSize, countLines, largeInputNote, computeHistogram, histogramByTime, topHosts, gunzipText, extractZipEntries, resetFilterState, sanitizeCustomRules, parseCustomRulesFile, serializeCustomRules, mergeCustomRules, isInsecureApiUrl, resolveApiTimeRange, buildApiRequest, fetchWithTimeout, fetchApiLogs, RENDER_BATCH, MAX_LOG_FILE_BYTES, LARGE_TEXT_CHARS, maskingSummaryText, maskedHeadlineWithCount, resolveInputText, unparsedNeedsRebuild, initialTheme, buildRawLinesExport, summaryCountsText, highlightSegments, buildEventGroups, printReportItems, bucketTimeRange, looksBinary, incidentText, httpBlocked, maskAllCategories, aiSendWarning, barOutsideRange, diffGroups, addQuestionToHistory, buildIncidentsJson, computeOffsets, visibleRange, aiEgressBlock, aiPinWarning, approveAIHost, resetAIHostApproval, hiddenFindingText, countSensitiveCategories, aiAttackFindings, extractLokiLines };
}
