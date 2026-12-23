/**
 * Detection of hidden content in logs: text that a viewer would not show.
 * Three families:
 *  - ANSI SGR codes that make text invisible (white on white, conceal),
 *  - invisible Unicode controls (zero-width, bidi overrides, BOM, tag chars),
 *  - HTML styling that hides text (color:white, display:none, visibility).
 */

const MAX_FINDINGS = 100;

// SGR sequences; the parameters decide whether text becomes invisible.
const ANSI_RE = /\u001b\[([0-9;]*)m/g;
const HIDING_SGR = new Set([8, 37, 47, 97, 107]);
const SGR_DETAILS = {
  8: 'ansiConceal',
  37: 'ansiWhiteFg',
  47: 'ansiWhiteBg',
  97: 'ansiWhiteFg',
  107: 'ansiWhiteBg',
};

const UNICODE_RE = /[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/gu;
const UNICODE_NAMES = {
  '\u00ad': 'soft hyphen',
  '\u200b': 'zero-width space',
  '\u200c': 'zero-width non-joiner',
  '\u200d': 'zero-width joiner',
  '\u200e': 'left-to-right mark',
  '\u200f': 'right-to-left mark',
  '\u202a': 'left-to-right embedding',
  '\u202b': 'right-to-left embedding',
  '\u202c': 'pop directional formatting',
  '\u202d': 'left-to-right override',
  '\u202e': 'right-to-left override',
  '\u2060': 'word joiner',
  '\ufeff': 'byte order mark',
};

const HTML_HIDDEN_RE = /<(?:span|font|div|p)[^>]*(?:color\s*:\s*(?:#fff(?:fff)?|white)|color\s*=\s*["']?(?:#fff(?:fff)?|white)|display\s*:\s*none|visibility\s*:\s*hidden)[^>]*>/gi;

/**
 * @param {string} text
 * @returns {number[]} index of each line start
 */
function lineStarts(text) {
  const starts = [0];
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  return starts;
}

/**
 * 1-based line number of an offset.
 * @param {number[]} starts
 * @param {number} offset
 * @returns {number}
 */
function lineOf(starts, offset) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

/**
 * Short readable excerpt around a match (escape sequences made visible).
 * @param {string} text
 * @param {number} offset
 * @param {number} length
 * @returns {string}
 */
function snippetAround(text, offset, length) {
  // Keep the excerpt inside the line the match is on.
  const lineStart = text.lastIndexOf('\n', offset - 1) + 1;
  const nextBreak = text.indexOf('\n', offset + length);
  const lineEnd = nextBreak === -1 ? text.length : nextBreak;
  const start = Math.max(lineStart, offset - 30);
  const end = Math.min(lineEnd, offset + length + 30);
  return text
    .slice(start, end)
    .replace(/\u001b/g, '\\e')
    .replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g, '')
    .replace(/[\u{e0000}-\u{e007f}]/gu, '')
    .replace(/\n/g, ' ');
}

/**
 * Find hidden-content markers in a log text.
 * @param {string} text
 * @returns {Array<{line: number, kind: 'ansi'|'unicode'|'html', detail: string, snippet: string}>}
 */
function findHiddenContentLines(text) {
  const source = String(text ?? '');
  const findings = [];
  if (!source) return findings;
  const starts = lineStarts(source);

  // ANSI: only sequences that hide text count.
  let m;
  ANSI_RE.lastIndex = 0;
  while ((m = ANSI_RE.exec(source)) && findings.length < MAX_FINDINGS) {
    const params = m[1].split(';').filter(Boolean).map(Number);
    const hiding = params.filter((code) => HIDING_SGR.has(code));
    if (!hiding.length) continue;
    findings.push({
      line: lineOf(starts, m.index),
      kind: 'ansi',
      detail: SGR_DETAILS[hiding[0]],
      snippet: snippetAround(source, m.index, m[0].length),
    });
  }

  // Invisible Unicode controls.
  UNICODE_RE.lastIndex = 0;
  while ((m = UNICODE_RE.exec(source)) && findings.length < MAX_FINDINGS) {
    findings.push({
      line: lineOf(starts, m.index),
      kind: 'unicode',
      detail: UNICODE_NAMES[m[0]] || 'invisible character',
      snippet: snippetAround(source, m.index, m[0].length),
    });
  }

  // HTML styling that hides text.
  HTML_HIDDEN_RE.lastIndex = 0;
  while ((m = HTML_HIDDEN_RE.exec(source)) && findings.length < MAX_FINDINGS) {
    findings.push({
      line: lineOf(starts, m.index),
      kind: 'html',
      detail: 'htmlHiddenStyle',
      snippet: snippetAround(source, m.index, m[0].length),
    });
  }

  findings.sort((a, b) => a.line - b.line);
  return findings.slice(0, MAX_FINDINGS);
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { findHiddenContentLines };
}
