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

function formatTime(iso) {
  if (!iso) return '';
  return iso.replace('T', ' ').replace(/\.\d+/, '');
}

const FACT_LABELS = {
  pl: { host: 'Host', time: 'Czas', user: 'Użytkownik', ip: 'Adres IP', process: 'Proces', rule: 'Reguła', level: 'Poziom' },
  en: { host: 'Host', time: 'Time', user: 'User', ip: 'IP address', process: 'Process', rule: 'Rule', level: 'Level' },
};

/**
 * @param {import('./parser.js').LogEvent} event
 * @param {'pl'|'en'} [lang]
 * @returns {Array<{label: string, value: string}>}
 */
function buildFacts(event, lang = 'pl') {
  const labels = FACT_LABELS[lang] ?? FACT_LABELS.pl;
  const facts = [];
  if (event.host) facts.push({ label: labels.host, value: event.host });
  if (event.time) facts.push({ label: labels.time, value: formatTime(event.time) });
  if (event.user) facts.push({ label: labels.user, value: event.user });
  if (event.ip) facts.push({ label: labels.ip, value: event.ip });
  if (event.process) facts.push({ label: labels.process, value: event.process });
  if (event.rule.name && event.rule.id) {
    facts.push({ label: labels.rule, value: `${event.rule.name} (${event.rule.id})` });
  } else if (event.rule.name) {
    facts.push({ label: labels.rule, value: event.rule.name });
  }
  if (event.rule.level != null) facts.push({ label: labels.level, value: String(event.rule.level) });
  return facts;
}

function matchesRule(rule, event) {
  let matched = false;
  if (rule.groups && rule.groups.length) {
    if (!rule.groups.some((g) => event.rule.groups.includes(g))) return false;
    matched = true;
  }
  if (rule.pattern) {
    const text = `${event.rule.name ?? ''} ${event.message ?? ''}`;
    if (!rule.pattern.test(text)) return false;
    matched = true;
  }
  return matched;
}

/**
 * Explain a log event in plain language.
 * @param {import('./parser.js').LogEvent} event
 * @param {'pl'|'en'} [lang] - explanation language (UI chrome stays Polish)
 * @returns {Explanation}
 */
function explainEvent(event, lang = 'pl') {
  const isEn = lang === 'en';
  const facts = buildFacts(event, lang);
  let headline = isEn ? 'Unrecognized event' : 'Nierozpoznane zdarzenie';
  let detail = isEn
    ? 'I cannot explain this entry clearly - facts and raw content below.'
    : 'Nie umiem jednoznacznie wyjaśnić tego wpisu - poniżej fakty i surowa treść.';
  let confidence = 'unknown';

  const custom = event.extra ? event.extra.customExplanation : null;
  if (custom) {
    headline = custom;
    detail = isEn ? 'You added this explanation yourself - it comes from your rules.' : 'To wyjaśnienie dodałeś sam - pochodzi z Twoich reguł.';
    confidence = 'certain';
  } else {
    for (const rule of RULES) {
      if (matchesRule(rule, event)) {
        headline = isEn ? (rule.headlineEn ?? rule.headline) : rule.headline;
        detail = isEn ? (rule.detailEn ?? rule.detail) : rule.detail;
        confidence = rule.confidence ?? 'likely';
        break;
      }
    }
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
  module.exports = { explainEvent };
}
