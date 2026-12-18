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

const PLACEHOLDER_RE = /^\[[^\]\n]+-\d+\]$/;

const TOKEN_KV_RE = /(["']?\b(?:access[_-]?token|refresh[_-]?token|auth[_-]?token|api[_-]?key|apikey|authorization|token)\b["']?\s*[:=]\s*)((?:Bearer|Basic)\s+)?(?:\[[^\]\n]+-\d+\]|"([^"\n]*)"|'([^'\n]*)'|([^\s,;&}\]]+))/gi;
const BEARER_RE = /(\bBearer\s+)([A-Za-z0-9._~+/=-]{8,})/gi;
const BASIC_RE = /(\bBasic\s+)([A-Za-z0-9+/=]{8,})/gi;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g;
const KNOWN_TOKEN_RES = [
  /\bsk-[A-Za-z0-9_-]{8,}\b/g,
  /\bghp_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
  /\bnpm_[A-Za-z0-9]{36}\b/g,
];

const SECRET_PEM_RE = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;
const SECRET_COOKIE_RE = /(["']?\b(?:set-cookie|cookie)\b["']?\s*[:=]\s*)([^\n]+)/gi;
const SECRET_KV_RE = /(["']?\b(?:passphrase|password|passwd|pwd|client[_-]?secret|private[_-]?key|credentials?|secret|session(?:id)?|csrf|xsrf)\b["']?\s*[:=]\s*)(?:\[[^\]\n]+-\d+\]|"([^"\n]*)"|'([^'\n]*)'|([^\s,;&}\]]+))/gi;

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
const IPV6_CANDIDATE_RE = /[0-9A-Fa-f:]{2,}/g;
const IPV6_GROUP_RE = /^[0-9A-Fa-f]{1,4}$/;

/**
 * Validate an IPv6 candidate found by IPV6_CANDIDATE_RE.
 * Accepts full 8-group addresses and shortened forms with a single "::".
 * Rejects times (12:34:56), short hex words and malformed candidates.
 * @param {string} candidate
 * @returns {boolean}
 */
function isValidIPv6(candidate) {
  if (typeof candidate !== 'string') return false;
  const colonCount = (candidate.match(/:/g) || []).length;
  if (colonCount < 2) return false;
  const compressedParts = candidate.split('::');
  if (compressedParts.length > 2) return false;
  if (compressedParts.length === 2) {
    const left = compressedParts[0] === '' ? [] : compressedParts[0].split(':');
    const right = compressedParts[1] === '' ? [] : compressedParts[1].split(':');
    if (!left.every((group) => IPV6_GROUP_RE.test(group))) return false;
    if (!right.every((group) => IPV6_GROUP_RE.test(group))) return false;
    const total = left.length + right.length;
    return total >= 1 && total <= 7;
  }
  const groups = candidate.split(':');
  if (groups.length !== 8) return false;
  return groups.every((group) => IPV6_GROUP_RE.test(group));
}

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

  const tokenPatterns = normalized.tokens
    ? KNOWN_TOKEN_RES.concat([JWT_RE])
    : [];

  function maskQuotedKeyValues(text, regex, kind) {
    regex.lastIndex = 0;
    return text.replace(regex, (match, prefix, doubleQuoted, singleQuoted, bare) => {
      const value = doubleQuoted !== undefined ? doubleQuoted : singleQuoted !== undefined ? singleQuoted : bare;
      if (value === undefined || value === '') return match;
      if (PLACEHOLDER_RE.test(value.trim())) return match;
      const quote = doubleQuoted !== undefined ? '"' : singleQuoted !== undefined ? "'" : '';
      return `${prefix}${quote}${tokenFor(kind, value)}${quote}`;
    });
  }

  function maskTokenKeyValues(text) {
    TOKEN_KV_RE.lastIndex = 0;
    return text.replace(TOKEN_KV_RE, (match, prefix, scheme, doubleQuoted, singleQuoted, bare) => {
      const value = doubleQuoted !== undefined ? doubleQuoted : singleQuoted !== undefined ? singleQuoted : bare;
      if (value === undefined || value === '') return match;
      if (PLACEHOLDER_RE.test(value.trim())) return match;
      const quote = doubleQuoted !== undefined ? '"' : singleQuoted !== undefined ? "'" : '';
      return `${prefix}${scheme || ''}${quote}${tokenFor('tokens', value)}${quote}`;
    });
  }

  function maskSchemeValues(text, regex) {
    regex.lastIndex = 0;
    return text.replace(regex, (match, prefix, value) => {
      if (!value || PLACEHOLDER_RE.test(value)) return match;
      return `${prefix}${tokenFor('tokens', value)}`;
    });
  }

  function maskCookies(text) {
    SECRET_COOKIE_RE.lastIndex = 0;
    return text.replace(SECRET_COOKIE_RE, (match, prefix, value) => {
      if (!value || !value.trim() || PLACEHOLDER_RE.test(value.trim())) return match;
      return `${prefix}${tokenFor('secrets', value)}`;
    });
  }

  function maskTokens(text) {
    let out = maskTokenKeyValues(text);
    out = maskSchemeValues(out, BEARER_RE);
    out = maskSchemeValues(out, BASIC_RE);
    for (const regex of tokenPatterns) {
      regex.lastIndex = 0;
      out = out.replace(regex, (match) => (match ? tokenFor('tokens', match) : match));
    }
    return out;
  }

  function maskSecrets(text) {
    let out = text;
    SECRET_PEM_RE.lastIndex = 0;
    out = out.replace(SECRET_PEM_RE, (match) => tokenFor('secrets', match));
    out = maskCookies(out);
    out = maskQuotedKeyValues(out, SECRET_KV_RE, 'secrets');
    return out;
  }

  function maskIps(text) {
    let out = text;
    IPV4_RE.lastIndex = 0;
    out = out.replace(IPV4_RE, (match) => tokenFor('ips', match));
    IPV6_CANDIDATE_RE.lastIndex = 0;
    out = out.replace(IPV6_CANDIDATE_RE, (match) => (isValidIPv6(match) ? tokenFor('ips', match) : match));
    return out;
  }

  function mask(text) {
    const input = text === null || text === undefined ? '' : String(text);
    if (!enabled || !input) return input;
    let out = input;
    for (const { regex, label } of customPatterns) {
      regex.lastIndex = 0;
      out = out.replace(regex, (match) => (match ? customTokenFor(label, match) : match));
    }
    if (normalized.tokens) out = maskTokens(out);
    if (normalized.secrets) out = maskSecrets(out);
    if (normalized.emails) {
      EMAIL_RE.lastIndex = 0;
      out = out.replace(EMAIL_RE, (match) => (match ? tokenFor('emails', match) : match));
    }
    if (normalized.ips) out = maskIps(out);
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
    isValidIPv6,
    sanitizeMaskingSettings,
    maskingSettingsKey,
    createMasker,
  };
}
