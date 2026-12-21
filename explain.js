const RULES = (typeof module !== 'undefined' && module.exports)
  ? require('./rules.js').EXPLANATION_RULES
  : EXPLANATION_RULES;

/**
 * @typedef {Object} Explanation
 * @property {string} headline
 * @property {string} detail
 * @property {'certain'|'likely'|'unknown'} confidence
 * @property {import('./parser.js').Severity} severity
 * @property {Array<{label: string, value: string}>} facts
 */

function pad2(n) {
  return String(n).padStart(2, '0');
}

function formatLocalTimeParts(value) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return {
    day: pad2(date.getDate()),
    month: pad2(date.getMonth() + 1),
    year: String(date.getFullYear()),
    hours: pad2(date.getHours()),
    minutes: pad2(date.getMinutes()),
    seconds: pad2(date.getSeconds()),
  };
}

/**
 * Format an ISO timestamp (or epoch milliseconds) in the viewer's local time.
 * Falls back to the raw string when the value cannot be parsed as a date.
 * @param {string|number|null|undefined} value
 * @param {string} [lang]
 * @returns {string}
 */
function formatTime(value, lang = 'pl') {
  if (value == null || value === '') return '';
  const p = formatLocalTimeParts(value);
  if (!p) return String(value).replace('T', ' ').replace(/\.\d+/, '');
  return lang === 'en'
    ? `${p.year}-${p.month}-${p.day} ${p.hours}:${p.minutes}:${p.seconds}`
    : `${p.day}.${p.month}.${p.year}, ${p.hours}:${p.minutes}:${p.seconds}`;
}

/**
 * Short local time for chart axes and tooltips: `DD.MM HH:MM` (pl) or `MM-DD HH:MM` (en).
 * @param {string|number|null|undefined} value
 * @param {string} [lang]
 * @returns {string}
 */
function formatTimeShort(value, lang = 'pl') {
  if (value == null || value === '') return '';
  const p = formatLocalTimeParts(value);
  if (!p) return formatTime(value, lang);
  return lang === 'en'
    ? `${p.month}-${p.day} ${p.hours}:${p.minutes}`
    : `${p.day}.${p.month} ${p.hours}:${p.minutes}`;
}

const FACT_LABELS = {
  pl: {
    host: 'Host', time: 'Czas', user: 'Użytkownik', ip: 'Adres IP', process: 'Proces', rule: 'Reguła', level: 'Poziom',
    status: 'Kod odpowiedzi', bytes: 'Rozmiar odpowiedzi', referrer: 'Skąd przyszedł', userAgent: 'Przeglądarka',
    location: 'Lokalizacja', facility: 'Facility',
  },
  en: {
    host: 'Host', time: 'Time', user: 'User', ip: 'IP address', process: 'Process', rule: 'Rule', level: 'Level',
    status: 'Status code', bytes: 'Response size', referrer: 'Referrer', userAgent: 'User agent',
    location: 'Location', facility: 'Facility',
  },
};

/**
 * @param {import('./parser.js').LogEvent} event
 * @param {string} [lang]
 * @returns {Array<{label: string, value: string}>}
 */
function buildFacts(event, lang = 'pl') {
  const labels = FACT_LABELS[lang] ?? FACT_LABELS.pl;
  const facts = [];
  // `key` is stable across languages - the UI uses it to turn a fact into a filter.
  if (event.host) facts.push({ key: 'host', label: labels.host, value: event.host });
  if (event.time) facts.push({ key: 'time', label: labels.time, value: formatTime(event.time, lang) });
  if (event.user) facts.push({ key: 'user', label: labels.user, value: event.user });
  if (event.ip) facts.push({ key: 'ip', label: labels.ip, value: event.ip });
  if (event.process) facts.push({ key: 'process', label: labels.process, value: event.process });
  if (event.rule.name && event.rule.id) {
    facts.push({ key: 'rule', label: labels.rule, value: `${event.rule.name} (${event.rule.id})` });
  } else if (event.rule.name) {
    facts.push({ key: 'rule', label: labels.rule, value: event.rule.name });
  }
  if (event.rule.level != null) facts.push({ key: 'level', label: labels.level, value: String(event.rule.level) });
  const extra = event.extra || {};
  if (extra.status != null) facts.push({ key: 'status', label: labels.status, value: String(extra.status) });
  if (extra.bytes != null) facts.push({ key: 'bytes', label: labels.bytes, value: String(extra.bytes) });
  if (extra.referrer) facts.push({ key: 'referrer', label: labels.referrer, value: String(extra.referrer) });
  if (extra.userAgent) facts.push({ key: 'userAgent', label: labels.userAgent, value: String(extra.userAgent) });
  if (extra.location) facts.push({ key: 'location', label: labels.location, value: String(extra.location) });
  if (extra.facility) facts.push({ key: 'facility', label: labels.facility, value: String(extra.facility) });
  return facts;
}

function matchesRule(rule, event) {
  let matched = false;
  if (rule.groups && rule.groups.length) {
    if (!rule.groups.some((g) => event.rule.groups.includes(g))) return false;
    matched = true;
  }
  if (rule.pattern) {
    // The process tag is part of the identity too: syslog moves markers like
    // %ASA-4-106023 or %LINK-3-UPDOWN into the process field.
    const text = `${event.process ?? ''} ${event.rule.name ?? ''} ${event.message ?? ''}`;
    if (!rule.pattern.test(text)) return false;
    matched = true;
  }
  return matched;
}

function resolveExplanation(event) {
  const custom = event.extra ? event.extra.customExplanation : null;
  if (custom) return { custom, rule: null };
  for (const rule of RULES) {
    if (matchesRule(rule, event)) return { custom: null, rule };
  }
  return { custom: null, rule: null };
}

/**
 * Cheap headline-only lookup used for grouping large logs - skips facts and detail.
 * @param {import('./parser.js').LogEvent} event
 * @param {string} [lang]
 * @returns {string}
 */
function explainHeadline(event, lang = 'pl') {
  const isEn = lang === 'en';
  const found = resolveExplanation(event);
  if (found.custom) return found.custom;
  if (found.rule) return isEn ? (found.rule.headlineEn ?? found.rule.headline) : found.rule.headline;
  return isEn ? 'Unrecognized event' : 'Nierozpoznane zdarzenie';
}

/**
 * Explain a log event in plain language.
 * @param {import('./parser.js').LogEvent} event
 * @param {string} [lang] - explanation language (UI chrome stays Polish)
 * @returns {Explanation}
 */
function explainEvent(event, lang = 'pl') {
  const isEn = lang === 'en';
  const facts = buildFacts(event, lang);
  let headline = isEn ? 'Unrecognized event' : 'Nierozpoznane zdarzenie';
  let detail = isEn
    ? 'I cannot explain this entry clearly - facts and raw content below.'
    : 'Nie umiem jednoznacznie wyjaśnić tego wpisu - poniżej fakty i surowa treść.';
  /** @type {'certain'|'likely'|'unknown'} */
  let confidence = 'unknown';

  const found = resolveExplanation(event);
  if (found.custom) {
    headline = found.custom;
    detail = isEn ? 'You added this explanation yourself - it comes from your rules.' : 'To wyjaśnienie dodałeś sam - pochodzi z Twoich reguł.';
    confidence = 'certain';
  } else if (found.rule) {
    const rule = found.rule;
    headline = isEn ? (rule.headlineEn ?? rule.headline) : rule.headline;
    detail = isEn ? (rule.detailEn ?? rule.detail) : rule.detail;
    confidence = rule.confidence ?? 'likely';
  }

  const context = [];
  if (event.host) context.push(isEn ? `Host: ${event.host}.` : `Miejsce: ${event.host}.`);
  if (event.user) context.push(isEn ? `User: ${event.user}.` : `Użytkownik: ${event.user}.`);
  if (event.ip) context.push(isEn ? `Address: ${event.ip}.` : `Adres: ${event.ip}.`);
  if (context.length) detail += ' ' + context.join(' ');

  if (event.extra && typeof event.extra.firedtimes === 'number' && event.extra.firedtimes > 1) {
    detail += isEn
      ? ` This event repeated ${event.extra.firedtimes} times.`
      : ` To zdarzenie powtórzyło się ${event.extra.firedtimes} razy.`;
  }

  return { headline, detail, confidence, severity: event.severity, facts };
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { explainEvent, explainHeadline, formatTime, formatTimeShort };
}
