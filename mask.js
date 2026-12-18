const MASKING_SETTINGS_KEY = 'maskingSettings';
const MAX_CUSTOM_PATTERNS = 20;
const MAX_MASK_PATTERN_LENGTH = 200;
const MAX_MASK_LABEL_LENGTH = 24;

const MASKING_DEFAULTS = Object.freeze({
  enabled: true,
  secrets: true,
  tokens: true,
  emails: true,
  ips: false,
  customPatterns: Object.freeze([]),
});

const MASK_LABELS = {
  pl: { secrets: 'HASŁO', tokens: 'TOKEN', emails: 'E-MAIL', ips: 'IP', custom: 'WŁASNE' },
  en: { secrets: 'PASSWORD', tokens: 'TOKEN', emails: 'EMAIL', ips: 'IP', custom: 'CUSTOM' },
};

/**
 * Normalize a custom pattern label: uppercase, no brackets, spaces to dashes, max 24 chars.
 * @param {*} label
 * @returns {string}
 */
function normalizeMaskLabel(label) {
  if (typeof label !== 'string') return '';
  return label
    .toUpperCase()
    .replace(/[\[\]{}()]/g, '')
    .replace(/\s+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, MAX_MASK_LABEL_LENGTH)
    .replace(/-+$/g, '');
}

/**
 * @param {*} pattern
 * @returns {boolean}
 */
function isValidMaskingPattern(pattern) {
  if (typeof pattern !== 'string') return false;
  const trimmed = pattern.trim();
  if (!trimmed || trimmed.length > MAX_MASK_PATTERN_LENGTH) return false;
  try {
    new RegExp(trimmed, 'gi');
    return true;
  } catch (e) {
    return false;
  }
}

/**
 * @param {*} value
 * @returns {Array<{pattern: string, label: string}>}
 */
function sanitizeCustomPatterns(value) {
  if (!Array.isArray(value)) return [];
  const out = [];
  const seen = new Set();
  for (const entry of value) {
    if (out.length >= MAX_CUSTOM_PATTERNS) break;
    if (!entry || typeof entry !== 'object') continue;
    const pattern = typeof entry.pattern === 'string' ? entry.pattern.trim() : '';
    if (!isValidMaskingPattern(pattern)) continue;
    const key = pattern.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ pattern, label: normalizeMaskLabel(entry.label) });
  }
  return out;
}

/**
 * @param {*} value
 * @returns {{enabled: boolean, secrets: boolean, tokens: boolean, emails: boolean, ips: boolean, customPatterns: Array<{pattern: string, label: string}>}}
 */
function sanitizeMaskingSettings(value) {
  const src = value && typeof value === 'object' ? value : {};
  const flag = (key, fallback) => (src[key] === undefined || src[key] === null ? fallback : Boolean(src[key]));
  return {
    enabled: flag('enabled', true),
    secrets: flag('secrets', true),
    tokens: flag('tokens', true),
    emails: flag('emails', true),
    ips: flag('ips', false),
    customPatterns: sanitizeCustomPatterns(src.customPatterns),
  };
}

/**
 * @param {*} settings
 * @returns {string}
 */
function maskingSettingsKey(settings) {
  return JSON.stringify(sanitizeMaskingSettings(settings));
}

/**
 * Build a stateful masker. The same original value always gets the same numbered placeholder
 * for the lifetime of the masker; a new masker restarts numbering.
 * @param {*} settings
 * @param {'pl'|'en'} [lang]
 * @returns {{enabled: boolean, key: string, mask: (text: string) => string}}
 */
function createMasker(settings, lang = 'pl') {
  const normalized = sanitizeMaskingSettings(settings);
  const language = lang === 'en' ? 'en' : 'pl';
  const labels = MASK_LABELS[language];
  const key = `${maskingSettingsKey(normalized)}|${language}`;
  const enabled = normalized.enabled && (
    normalized.secrets
    || normalized.tokens
    || normalized.emails
    || normalized.ips
    || normalized.customPatterns.length > 0
  );

  const tokenMaps = new Map();
  const tokenCounters = new Map();

  function tokenFor(kind, value) {
    const mapKey = String(kind);
    let map = tokenMaps.get(mapKey);
    if (!map) {
      map = new Map();
      tokenMaps.set(mapKey, map);
    }
    const valueKey = kind === 'emails' ? String(value).toLowerCase() : String(value);
    let token = map.get(valueKey);
    if (!token) {
      const next = (tokenCounters.get(mapKey) || 0) + 1;
      tokenCounters.set(mapKey, next);
      token = `[${labels[kind]}-${next}]`;
      map.set(valueKey, token);
    }
    return token;
  }

  function customTokenFor(label, value) {
    const effectiveLabel = label || labels.custom;
    const mapKey = `custom:${effectiveLabel}`;
    let map = tokenMaps.get(mapKey);
    if (!map) {
      map = new Map();
      tokenMaps.set(mapKey, map);
    }
    let token = map.get(value);
    if (!token) {
      const next = (tokenCounters.get(mapKey) || 0) + 1;
      tokenCounters.set(mapKey, next);
      token = `[${effectiveLabel}-${next}]`;
      map.set(value, token);
    }
    return token;
  }

  const customPatterns = normalized.customPatterns.map((entry) => ({
    regex: new RegExp(entry.pattern, 'gi'),
    label: entry.label || labels.custom,
  }));

  function mask(text) {
    const input = text === null || text === undefined ? '' : String(text);
    if (!enabled || !input) return input;
    let out = input;
    for (const { regex, label } of customPatterns) {
      regex.lastIndex = 0;
      out = out.replace(regex, (match) => (match ? customTokenFor(label, match) : match));
    }
    return out;
  }

  return { enabled, key, mask };
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    MASKING_SETTINGS_KEY,
    MASKING_DEFAULTS,
    MASK_LABELS,
    MAX_CUSTOM_PATTERNS,
    MAX_MASK_PATTERN_LENGTH,
    MAX_MASK_LABEL_LENGTH,
    normalizeMaskLabel,
    isValidMaskingPattern,
    sanitizeMaskingSettings,
    maskingSettingsKey,
    createMasker,
  };
}
