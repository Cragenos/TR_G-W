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

/**
 * @param {import('./parser.js').LogEvent} event
 * @returns {Array<{label: string, value: string}>}
 */
function buildFacts(event) {
  const facts = [];
  if (event.host) facts.push({ label: 'Host', value: event.host });
  if (event.time) facts.push({ label: 'Czas', value: formatTime(event.time) });
  if (event.user) facts.push({ label: 'Użytkownik', value: event.user });
  if (event.ip) facts.push({ label: 'Adres IP', value: event.ip });
  if (event.process) facts.push({ label: 'Proces', value: event.process });
  if (event.rule.name && event.rule.id) {
    facts.push({ label: 'Reguła', value: `${event.rule.name} (${event.rule.id})` });
  } else if (event.rule.name) {
    facts.push({ label: 'Reguła', value: event.rule.name });
  }
  if (event.rule.level != null) facts.push({ label: 'Poziom', value: String(event.rule.level) });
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
 * Explain a log event in plain Polish.
 * @param {import('./parser.js').LogEvent} event
 * @returns {Explanation}
 */
function explainEvent(event) {
  const facts = buildFacts(event);
  let headline = 'Nierozpoznane zdarzenie';
  let detail = 'Nie umiem jednoznacznie wyjaśnić tego wpisu - poniżej fakty i surowa treść.';
  let confidence = 'unknown';

  const custom = event.extra ? event.extra.customExplanation : null;
  if (custom) {
    headline = custom;
    detail = 'To wyjaśnienie dodałeś sam - pochodzi z Twoich reguł.';
    confidence = 'certain';
  } else {
    for (const rule of RULES) {
      if (matchesRule(rule, event)) {
        headline = rule.headline;
        detail = rule.detail;
        confidence = rule.confidence ?? 'likely';
        break;
      }
    }
  }

  const context = [];
  if (event.host) context.push(`Miejsce: ${event.host}.`);
  if (event.user) context.push(`Użytkownik: ${event.user}.`);
  if (event.ip) context.push(`Adres: ${event.ip}.`);
  if (context.length) detail += ' ' + context.join(' ');

  if (event.extra && typeof event.extra.firedtimes === 'number' && event.extra.firedtimes > 1) {
    detail += ` To zdarzenie powtórzyło się ${event.extra.firedtimes} razy.`;
  }

  return { headline, detail, confidence, severity: event.severity, facts };
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { explainEvent };
}
