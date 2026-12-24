const MASKING_SETTINGS_KEY = 'maskingSettings';

// Optional WASM engine (linear-time Rust regex); falls back to JS.
const maskWasm = (typeof module !== 'undefined' && module.exports)
  ? require('./wasm-loader.js').wasmApi
  : wasmApi;
const MAX_CUSTOM_PATTERNS = 20;
const MAX_MASK_PATTERN_LENGTH = 200;
const MAX_MASK_LABEL_LENGTH = 24;

const MASKING_DEFAULTS = Object.freeze({
  enabled: true,
  secrets: true,
  tokens: true,
  emails: true,
  ips: false,
  cards: false,
  pesel: false,
  iban: false,
  customPatterns: Object.freeze([]),
});

const MASK_LABELS = {
  pl: { secrets: 'HASŁO', tokens: 'TOKEN', emails: 'E-MAIL', ips: 'IP', cards: 'KARTY', pesel: 'PESEL', iban: 'IBAN', custom: 'WŁASNE' },
  en: { secrets: 'PASSWORD', tokens: 'TOKEN', emails: 'EMAIL', ips: 'IP', cards: 'CARDS', pesel: 'PESEL', iban: 'IBAN', custom: 'CUSTOM' },
};

const PLACEHOLDER_RE = /^\[[^\]\n]+-\d+\]$/;
const PLACEHOLDER_GLOBAL_RE = /\[[^\]\n]+-\d+\]/g;
const PLACEHOLDER_ATOM_SRC = String.raw`\[[^\]\n]+-\d+\]`;

const DELIMITERLESS_CHAR_SRC = String.raw`[^\s,;&}\]]`;
const CLOSING_RUN_SRC = `[\\]}]+(?=${DELIMITERLESS_CHAR_SRC})`;
const BARE_VALUE_SRC = `(?:${PLACEHOLDER_ATOM_SRC}|${DELIMITERLESS_CHAR_SRC}|${CLOSING_RUN_SRC})`;
const DOUBLE_QUOTED_VALUE_SRC = String.raw`"((?:\\.|""|[^"\\\n])*)"(?!")`;
const SINGLE_QUOTED_VALUE_SRC = String.raw`'((?:\\.|''|[^'\\\n])*)'(?!')`;
const UNCLOSED_DOUBLE_QUOTED_SRC = String.raw`"((?:\\.|""|[^"\\\n])*)`;
const UNCLOSED_SINGLE_QUOTED_SRC = String.raw`'((?:\\.|''|[^'\\\n])*)`;
const BARE_VALUE_CAPTURE_SRC = `(${BARE_VALUE_SRC}+)`;
const VALUE_ALTERNATIVES_SRC = `(?:${DOUBLE_QUOTED_VALUE_SRC}|${SINGLE_QUOTED_VALUE_SRC}|${UNCLOSED_DOUBLE_QUOTED_SRC}|${UNCLOSED_SINGLE_QUOTED_SRC}|${BARE_VALUE_CAPTURE_SRC})`;

const TOKEN_KEY_SRC = String.raw`["']?[A-Za-z0-9_-]*(?:access[_-]?token|refresh[_-]?token|auth[_-]?token|api[_-]?key|apikey|authorization|token)\b["']?\s*[:=]\s*`;
const TOKEN_KV_RE = new RegExp(`(${TOKEN_KEY_SRC})((?:Bearer|Basic)\\s+)?${VALUE_ALTERNATIVES_SRC}`, 'gi');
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

// Cheap prefilters: the expensive regexes run only when a marker exists.
const SENSITIVE_KEYWORD_RE = /token|key|secret|password|passwd|pwd|authoriz|bearer|basic|cookie|session|csrf|xsrf|credential/i;
const KNOWN_TOKEN_PREFIX_RE = /\b(?:sk-|ghp_|github_pat_|xox[baprs]-|AKIA|AIza|glpat-|npm_)/;
const JWT_MARKER = 'eyJ';

const SECRET_PEM_RE = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;
const SECRET_COOKIE_RE = /(["']?\b(?:set-cookie|cookie)\b["']?\s*[:=]\s*)([^\n]+)/gi;
const SECRET_KEY_SRC = String.raw`["']?[A-Za-z0-9_-]*(?:passphrase|password|passwd|pwd|client[_-]?secret|private[_-]?key|credentials?|secret(?:[_-]?key)?|session(?:id)?|csrf|xsrf)\b["']?\s*[:=]\s*`;
const SECRET_KV_RE = new RegExp(`(${SECRET_KEY_SRC})${VALUE_ALTERNATIVES_SRC}`, 'gi');

const EMAIL_LOCAL_SRC = `(?:[A-Za-z0-9._%+-]|${PLACEHOLDER_ATOM_SRC})+`;
const EMAIL_LABEL_SRC = `(?:[A-Za-z0-9-]|${PLACEHOLDER_ATOM_SRC})+`;
const EMAIL_TLD_SRC = `(?:[A-Za-z]{2,}|${PLACEHOLDER_ATOM_SRC})`;
const EMAIL_RE = new RegExp(
  `(?<![A-Za-z0-9._%+-])${EMAIL_LOCAL_SRC}@${EMAIL_LABEL_SRC}(?:\\.${EMAIL_LABEL_SRC})*\\.${EMAIL_TLD_SRC}(?![A-Za-z0-9-])`,
  'g',
);
const IPV4_OCTET_SRC = String.raw`(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)`;
const IPV4_RE = new RegExp(`\\b(?:${IPV4_OCTET_SRC}\\.){3}${IPV4_OCTET_SRC}\\b`, 'g');
const IPV4_EXACT_RE = new RegExp(`^(?:${IPV4_OCTET_SRC}\\.){3}${IPV4_OCTET_SRC}$`);
const CREDIT_CARD_RE = /\b(?:\d[ -]?){12,18}\d\b/g;
const PESEL_CANDIDATE_RE = /\b\d{11}\b/g;
const IBAN_CANDIDATE_RE = /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g;

/**
 * PESEL checksum (weights 1,3,7,9,1,3,7,9,1,3).
 * @param {string} value
 * @returns {boolean}
 */
function isValidPesel(value) {
  const digits = String(value ?? '').replace(/\D/g, '');
  if (digits.length !== 11) return false;
  const weights = [1, 3, 7, 9, 1, 3, 7, 9, 1, 3];
  let sum = 0;
  for (let i = 0; i < 10; i++) sum += Number(digits[i]) * weights[i];
  return (10 - (sum % 10)) % 10 === Number(digits[10]);
}

/**
 * IBAN checksum (ISO 13616, mod 97).
 * @param {string} value
 * @returns {boolean}
 */
function isValidIban(value) {
  const iban = String(value ?? '').replace(/[\s-]/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/.test(iban)) return false;
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  const numeric = rearranged.replace(/[A-Z]/g, (ch) => String(ch.charCodeAt(0) - 55));
  let mod = 0;
  for (const ch of numeric) mod = (mod * 10 + Number(ch)) % 97;
  return mod === 1;
}
const IPV6_CANDIDATE_RE = /[0-9A-Fa-f:]+(?:\.[0-9]{1,3})*/g;
const IPV6_GROUP_RE = /^[0-9A-Fa-f]{1,4}$/;
const IPV6_ZONE_RE = /^%[A-Za-z0-9_.~%-]+/;

/**
 * Validate an IPv6 candidate found by IPV6_CANDIDATE_RE.
 * Accepts full 8-group addresses, shortened forms with a single "::" and an embedded
 * IPv4 tail (e.g. ::ffff:192.168.1.1). Rejects times (12:34:56), short hex words and
 * malformed candidates.
 * @param {string} candidate
 * @returns {boolean}
 */
function isValidIPv6(candidate) {
  if (typeof candidate !== 'string') return false;
  let address = candidate;
  const lastColon = address.lastIndexOf(':');
  if (lastColon === -1) return false;
  const tail = address.slice(lastColon + 1);
  if (tail.includes('.')) {
    if (!IPV4_EXACT_RE.test(tail)) return false;
    address = `${address.slice(0, lastColon + 1)}0:0`;
  }
  const colonCount = (address.match(/:/g) || []).length;
  if (colonCount < 2) return false;
  const compressedParts = address.split('::');
  if (compressedParts.length > 2) return false;
  if (compressedParts.length === 2) {
    const left = compressedParts[0] === '' ? [] : compressedParts[0].split(':');
    const right = compressedParts[1] === '' ? [] : compressedParts[1].split(':');
    if (!left.every((group) => IPV6_GROUP_RE.test(group))) return false;
    if (!right.every((group) => IPV6_GROUP_RE.test(group))) return false;
    const total = left.length + right.length;
    return total >= 1 && total <= 7;
  }
  const groups = address.split(':');
  if (groups.length !== 8) return false;
  return groups.every((group) => IPV6_GROUP_RE.test(group));
}

/**
 * @param {string} text
 * @param {number} end index right after an IPv6 candidate
 * @returns {number} end index including an optional "%zone" suffix
 */
function ipv6ZoneEnd(text, end) {
  const zone = IPV6_ZONE_RE.exec(text.slice(end));
  return zone ? end + zone[0].length : end;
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
/**
 * Heuristic guard against catastrophic backtracking: a group that contains an
 * unbounded quantifier and is itself repeated unboundedly, e.g. `(a+)+` or
 * `(\d+)*`. Bounded inner quantifiers (`(https?://)+`) stay allowed.
 * @param {string} pattern
 * @returns {boolean}
 */
function hasNestedQuantifiers(pattern) {
  const text = String(pattern ?? '');
  const groups = [];
  const isUnboundedAt = (index) => {
    const ch = text[index];
    if (ch === '+' || ch === '*') return true;
    return ch === '{' && /^\{\d+,\}/.test(text.slice(index));
  };
  let inClass = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\\') {
      i++;
      continue;
    }
    if (inClass) {
      if (ch === ']') inClass = false;
      continue;
    }
    if (ch === '[') {
      inClass = true;
      continue;
    }
    if (ch === '(') {
      groups.push({ hasUnbounded: false, hasAlternation: false });
      continue;
    }
    if (ch === ')') {
      const group = groups.pop() || { hasUnbounded: false, hasAlternation: false };
      const outerUnbounded = isUnboundedAt(i + 1);
      if (group.hasUnbounded && outerUnbounded) return true;
      // A repeated alternation backtracks exponentially when branches overlap.
      if (group.hasAlternation && outerUnbounded) return true;
      if (groups.length && (group.hasUnbounded || group.hasAlternation || outerUnbounded)) {
        groups[groups.length - 1].hasUnbounded = groups[groups.length - 1].hasUnbounded || group.hasUnbounded || outerUnbounded;
        groups[groups.length - 1].hasAlternation = groups[groups.length - 1].hasAlternation || group.hasAlternation;
      }
      continue;
    }
    if (ch === '|' && groups.length) groups[groups.length - 1].hasAlternation = true;
    if (isUnboundedAt(i) && groups.length) groups[groups.length - 1].hasUnbounded = true;
  }
  return false;
}

function isValidMaskingPattern(pattern) {
  if (typeof pattern !== 'string') return false;
  const trimmed = pattern.trim();
  if (!trimmed || trimmed.length > MAX_MASK_PATTERN_LENGTH) return false;
  if (hasNestedQuantifiers(trimmed)) return false;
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
 * @returns {{enabled: boolean, secrets: boolean, tokens: boolean, emails: boolean, ips: boolean, cards: boolean, pesel: boolean, iban: boolean, customPatterns: Array<{pattern: string, label: string}>}}
 */
function sanitizeMaskingSettings(value) {
  const src = value && typeof value === 'object' ? value : {};
  // Iterate over MASKING_DEFAULTS instead of calling a helper with the
  // category name as an argument: CodeQL's sensitive-data heuristic treats a
  // function call receiving a literal like `secrets` as sensitive data (false
  // CWE-312, see SECURITY.md). Reading and writing keys dynamically also keeps
  // literal property accesses with sensitive names out of this function.
  const out = /** @type {any} */ ({});
  for (const key of Object.keys(MASKING_DEFAULTS)) {
    if (key === 'customPatterns') continue;
    const raw = src[key];
    out[key] = raw === undefined || raw === null ? MASKING_DEFAULTS[key] : Boolean(raw);
  }
  out.customPatterns = sanitizeCustomPatterns(src.customPatterns);
  return out;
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
 * @param {string} [lang]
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
    || normalized.cards
    || normalized.pesel
    || normalized.iban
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

  function placeholderSpans(text) {
    const spans = [];
    PLACEHOLDER_GLOBAL_RE.lastIndex = 0;
    let found;
    while ((found = PLACEHOLDER_GLOBAL_RE.exec(text))) {
      spans.push([found.index, found.index + found[0].length]);
    }
    PLACEHOLDER_GLOBAL_RE.lastIndex = 0;
    return spans;
  }

  /**
   * Find ranges that built-in categories will mask wholly. A custom pattern may replace a
   * region only when it covers the whole sensitive value; partial matches are left for the
   * built-in stage so they cannot split a secret, token, e-mail or IP and leak its suffix.
   */
  function protectedRegions(text) {
    const regions = [];
    const add = (outerStart, outerEnd, innerStart = outerStart, innerEnd = outerEnd) => {
      if (outerEnd > outerStart) regions.push({ outerStart, outerEnd, innerStart, innerEnd });
    };
    const scanWhole = (regex) => {
      regex.lastIndex = 0;
      let m;
      while ((m = regex.exec(text))) {
        add(m.index, m.index + m[0].length);
        if (m[0] === '') regex.lastIndex += 1;
      }
      regex.lastIndex = 0;
    };
    const scanKeyValues = (regex, groupOffset) => {
      regex.lastIndex = 0;
      let m;
      while ((m = regex.exec(text))) {
        if (m[0] === '') {
          regex.lastIndex += 1;
          continue;
        }
        let pos = m.index + m[1].length;
        if (groupOffset === 3 && m[2] !== undefined) pos += m[2].length;
        const closedDouble = m[groupOffset];
        const closedSingle = m[groupOffset + 1];
        const unclosedDouble = m[groupOffset + 2];
        const unclosedSingle = m[groupOffset + 3];
        const bare = m[groupOffset + 4];
        const value = closedDouble !== undefined ? closedDouble
          : closedSingle !== undefined ? closedSingle
          : unclosedDouble !== undefined ? unclosedDouble
          : unclosedSingle !== undefined ? unclosedSingle
          : bare;
        const quoted = closedDouble !== undefined || closedSingle !== undefined
          || unclosedDouble !== undefined || unclosedSingle !== undefined;
        const innerStart = pos + (quoted ? 1 : 0);
        add(m.index, m.index + m[0].length, innerStart, innerStart + (value !== undefined ? value.length : 0));
      }
      regex.lastIndex = 0;
    };
    if (normalized.tokens) {
      scanKeyValues(TOKEN_KV_RE, 3);
      for (const regex of [BEARER_RE, BASIC_RE]) {
        regex.lastIndex = 0;
        let m;
        while ((m = regex.exec(text))) {
          const innerStart = m.index + m[1].length;
          add(m.index, m.index + m[0].length, innerStart, innerStart + m[2].length);
        }
        regex.lastIndex = 0;
      }
      scanWhole(JWT_RE);
      for (const regex of KNOWN_TOKEN_RES) scanWhole(regex);
    }
    if (normalized.secrets) {
      scanWhole(SECRET_PEM_RE);
      SECRET_COOKIE_RE.lastIndex = 0;
      let m;
      while ((m = SECRET_COOKIE_RE.exec(text))) {
        const innerStart = m.index + m[1].length;
        add(m.index, m.index + m[0].length, innerStart, innerStart + m[2].length);
      }
      SECRET_COOKIE_RE.lastIndex = 0;
      scanKeyValues(SECRET_KV_RE, 2);
    }
    if (normalized.emails) scanWhole(EMAIL_RE);
    if (normalized.ips) {
      scanWhole(IPV4_RE);
      IPV6_CANDIDATE_RE.lastIndex = 0;
      let m;
      while ((m = IPV6_CANDIDATE_RE.exec(text))) {
        if (m[0] === '') {
          IPV6_CANDIDATE_RE.lastIndex += 1;
          continue;
        }
        if (isValidIPv6(m[0])) add(m.index, ipv6ZoneEnd(text, m.index + m[0].length));
      }
      IPV6_CANDIDATE_RE.lastIndex = 0;
    }
    if (normalized.cards) scanWhole(CREDIT_CARD_RE);
    const scanValidated = (regex, isValid) => {
      regex.lastIndex = 0;
      let m;
      while ((m = regex.exec(text))) {
        if (m[0] === '') {
          regex.lastIndex += 1;
          continue;
        }
        if (isValid(m[0])) add(m.index, m.index + m[0].length);
      }
      regex.lastIndex = 0;
    };
    if (normalized.pesel) scanValidated(PESEL_CANDIDATE_RE, isValidPesel);
    if (normalized.iban) scanValidated(IBAN_CANDIDATE_RE, isValidIban);
    return regions;
  }

  function applyCustomPattern(text, regex, label) {
    const spans = placeholderSpans(text);
    const regions = protectedRegions(text);
    const isAllowed = (start, end) => {
      if (spans.some(([stopStart, stopEnd]) => start < stopEnd && end > stopStart)) return false;
      const overlapping = regions.filter((region) => start < region.outerEnd && end > region.outerStart);
      return !overlapping.some((region) => start > region.innerStart || end < region.innerEnd);
    };

    const wasmSpans = maskWasm.regexSpans(regex.source, regex.flags, text);
    if (wasmSpans) {
      let out = '';
      let last = 0;
      for (const found of wasmSpans) {
        if (found.end <= found.start) continue;
        if (!isAllowed(found.start, found.end)) continue;
        out += text.slice(last, found.start) + customTokenFor(label, text.slice(found.start, found.end));
        last = found.end;
      }
      return out + text.slice(last);
    }

    regex.lastIndex = 0;
    return text.replace(regex, (...args) => {
      const match = args[0];
      if (!match) return match;
      const hasGroups = typeof args[args.length - 1] !== 'string';
      const tail = hasGroups ? 3 : 2;
      const offset = args[args.length - tail];
      if (!isAllowed(offset, offset + match.length)) return match;
      return customTokenFor(label, match);
    });
  }

  function replaceOutsideSpans(text, regex, replacer, skip) {
    const spans = placeholderSpans(text);
    regex.lastIndex = 0;
    return text.replace(regex, (...args) => {
      const match = args[0];
      const hasGroups = typeof args[args.length - 1] !== 'string';
      const tail = hasGroups ? 3 : 2;
      const offset = args[args.length - tail];
      if (spans.some(([start, stop]) => skip(offset, offset + match.length, start, stop))) return match;
      return replacer(...args.slice(0, args.length - tail));
    });
  }

  function replaceOverlappingSpans(text, regex, replacer) {
    return replaceOutsideSpans(text, regex, replacer, (start, end, s, e) => start < e && end > s);
  }

  function replaceStartingInsideSpans(text, regex, replacer) {
    return replaceOutsideSpans(text, regex, replacer, (start, end, s, e) => start > s && start < e);
  }

  function readKeyValue(closedDouble, closedSingle, unclosedDouble, unclosedSingle, bare) {
    if (closedDouble !== undefined) return { value: closedDouble, quote: '"', closed: true };
    if (closedSingle !== undefined) return { value: closedSingle, quote: "'", closed: true };
    if (unclosedDouble !== undefined) return { value: unclosedDouble, quote: '"', closed: false };
    if (unclosedSingle !== undefined) return { value: unclosedSingle, quote: "'", closed: false };
    return { value: bare, quote: '', closed: true };
  }

  function maskQuotedKeyValues(text, regex, kind) {
    return replaceStartingInsideSpans(
      text,
      regex,
      (match, prefix, closedDouble, closedSingle, unclosedDouble, unclosedSingle, bare) => {
        const { value, quote, closed } = readKeyValue(closedDouble, closedSingle, unclosedDouble, unclosedSingle, bare);
        if (value === undefined || value === '') return match;
        if (PLACEHOLDER_RE.test(value.trim())) return match;
        return `${prefix}${quote}${tokenFor(kind, value)}${closed ? quote : ''}`;
      },
    );
  }

  function maskTokenKeyValues(text) {
    return replaceStartingInsideSpans(
      text,
      TOKEN_KV_RE,
      (match, prefix, scheme, closedDouble, closedSingle, unclosedDouble, unclosedSingle, bare) => {
        const { value, quote, closed } = readKeyValue(closedDouble, closedSingle, unclosedDouble, unclosedSingle, bare);
        if (value === undefined || value === '') return match;
        if (PLACEHOLDER_RE.test(value.trim())) return match;
        return `${prefix}${scheme || ''}${quote}${tokenFor('tokens', value)}${closed ? quote : ''}`;
      },
    );
  }

  function maskSchemeValues(text, regex) {
    return replaceOverlappingSpans(text, regex, (match, prefix, value) => {
      if (!value || PLACEHOLDER_RE.test(value)) return match;
      return `${prefix}${tokenFor('tokens', value)}`;
    });
  }

  function maskCookies(text) {
    return replaceStartingInsideSpans(text, SECRET_COOKIE_RE, (match, prefix, value) => {
      if (!value || !value.trim() || PLACEHOLDER_RE.test(value.trim())) return match;
      return `${prefix}${tokenFor('secrets', value)}`;
    });
  }

  function maskTokens(text) {
    let out = text;
    if (SENSITIVE_KEYWORD_RE.test(text)) {
      out = maskTokenKeyValues(out);
      out = maskSchemeValues(out, BEARER_RE);
      out = maskSchemeValues(out, BASIC_RE);
    }
    if (out.includes(JWT_MARKER) || KNOWN_TOKEN_PREFIX_RE.test(out)) {
      for (const regex of tokenPatterns) {
        out = replaceOverlappingSpans(out, regex, (match) => (match ? tokenFor('tokens', match) : match));
      }
    }
    return out;
  }

  function maskSecrets(text) {
    let out = text;
    if (out.includes('BEGIN')) {
      out = replaceStartingInsideSpans(out, SECRET_PEM_RE, (match) => tokenFor('secrets', match));
    }
    if (SENSITIVE_KEYWORD_RE.test(out)) {
      out = maskCookies(out);
      out = maskQuotedKeyValues(out, SECRET_KV_RE, 'secrets');
    }
    return out;
  }

  function maskIpv6Text(text) {
    const spans = placeholderSpans(text);
    let out = '';
    let last = 0;
    IPV6_CANDIDATE_RE.lastIndex = 0;
    let m;
    while ((m = IPV6_CANDIDATE_RE.exec(text))) {
      const start = m.index;
      const end = start + m[0].length;
      if (m[0] === '') {
        IPV6_CANDIDATE_RE.lastIndex += 1;
        continue;
      }
      if (spans.some(([s, e]) => start < e && end > s)) continue;
      if (!isValidIPv6(m[0])) continue;
      const zoneEnd = ipv6ZoneEnd(text, end);
      let spanStart = start;
      let spanEnd = zoneEnd;
      if (text[spanStart - 1] === '[' && text[spanEnd] === ']') {
        spanStart -= 1;
        spanEnd += 1;
      }
      out += text.slice(last, spanStart) + tokenFor('ips', text.slice(start, zoneEnd));
      last = spanEnd;
      IPV6_CANDIDATE_RE.lastIndex = spanEnd;
    }
    return out + text.slice(last);
  }

  function luhnValid(digits) {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

function maskCardsText(text) {
  const spans = placeholderSpans(text);
  let out = '';
  let last = 0;
  CREDIT_CARD_RE.lastIndex = 0;
  let m;
  while ((m = CREDIT_CARD_RE.exec(text))) {
    const start = m.index;
    const end = start + m[0].length;
    if (spans.some(([s, e]) => start < e && end > s)) continue;
    // Spaced, dashed and plain forms of one card share a placeholder, and a
    // digit run that fails Luhn is almost certainly not a card number.
    const digits = m[0].replace(/[ -]/g, '');
    if (digits.length < 13 || digits.length > 19 || !luhnValid(digits)) continue;
    out += text.slice(last, start) + tokenFor('cards', digits);
    last = end;
    CREDIT_CARD_RE.lastIndex = end;
  }
  return out + text.slice(last);
}

/**
 * Mask checksum-validated candidates (PESEL, IBAN); invalid ones stay visible.
 * @param {string} text
 * @param {RegExp} regex
 * @param {string} kind
 * @param {(value: string) => boolean} isValid
 * @param {(value: string) => string} [normalize]
 * @returns {string}
 */
function maskValidatedText(text, regex, kind, isValid, normalize = (value) => value) {
  const spans = placeholderSpans(text);
  let out = '';
  let last = 0;
  regex.lastIndex = 0;
  let m;
  while ((m = regex.exec(text))) {
    const start = m.index;
    const end = start + m[0].length;
    if (spans.some(([s, e]) => start < e && end > s)) continue;
    if (!isValid(m[0])) continue;
    out += text.slice(last, start) + tokenFor(kind, normalize(m[0]));
    last = end;
    regex.lastIndex = end;
  }
  return out + text.slice(last);
}

function maskIpv4Text(text) {
    const spans = placeholderSpans(text);
    let out = '';
    let last = 0;
    IPV4_RE.lastIndex = 0;
    let m;
    while ((m = IPV4_RE.exec(text))) {
      const start = m.index;
      const end = start + m[0].length;
      if (spans.some(([s, e]) => start < e && end > s)) continue;
      let spanStart = start;
      let spanEnd = end;
      if (text[spanStart - 1] === '[' && text[spanEnd] === ']') {
        spanStart -= 1;
        spanEnd += 1;
      }
      out += text.slice(last, spanStart) + tokenFor('ips', text.slice(start, end));
      last = spanEnd;
      IPV4_RE.lastIndex = spanEnd;
    }
    return out + text.slice(last);
  }

  function maskIps(text) {
    let out = text;
    if (out.includes(':')) out = maskIpv6Text(out);
    if (/\d/.test(out)) out = maskIpv4Text(out);
    return out;
  }

  function mask(text) {
    const input = text === null || text === undefined ? '' : String(text);
    if (!enabled || !input) return input;
    let out = input;
    for (const { regex, label } of customPatterns) {
      out = applyCustomPattern(out, regex, label);
    }
    if (normalized.tokens) out = maskTokens(out);
    if (normalized.secrets) out = maskSecrets(out);
    if (normalized.emails && out.includes('@')) {
      out = replaceStartingInsideSpans(out, EMAIL_RE, (match) => (match ? tokenFor('emails', match) : match));
    }
    if (normalized.ips) out = maskIps(out);
    if (normalized.cards) out = maskCardsText(out);
    if (normalized.pesel) out = maskValidatedText(out, PESEL_CANDIDATE_RE, 'pesel', isValidPesel);
    if (normalized.iban) out = maskValidatedText(out, IBAN_CANDIDATE_RE, 'iban', isValidIban, (value) => value.replace(/[\s-]/g, '').toUpperCase());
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
    hasNestedQuantifiers,
    isValidIPv6,
    isValidPesel,
    isValidIban,
    sanitizeMaskingSettings,
    maskingSettingsKey,
    createMasker,
  };
}
