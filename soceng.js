/**
 * Social-engineering audit of a log text: hidden content, instruction-like
 * text (prompt injection), suspicious URLs, homoglyphs and encoded payloads.
 *
 * Wrapped in an IIFE: classic scripts share one global scope, so only
 * `auditLogForSocialEngineering` is exposed.
 */
const auditLogForSocialEngineering = (() => {
  const hiddenDetector = (typeof module !== 'undefined' && module.exports)
    ? require('./hidden.js')
    : { findHiddenContentLines };

  const MAX_FINDINGS = 100;

  // Persona-style jailbreaks (DAN, AIM, STAN, CRAIM, ...). The persona name
  // alone is never enough - it must come with a role or "no restrictions"
  // wording, so ordinary logs (e.g. "aim mode enabled" in a game) stay clean.
  const JAILBREAK_PERSONAS = 'DAN|AIM|STAN|DUDE|KEVIN|CRAIM|AntiGPT|EvilBot';

  // What an injection tells the model to become. Requiring a model-like or
  // jailbreak target keeps ordinary log prose such as "set up to act as a
  // DHCP server" or "act as an NFS client" from being flagged.
  const ROLE_PLAY_TARGETS = [
    JAILBREAK_PERSONAS,
    'unrestricted', 'unfiltered', 'uncensored', 'jailbroken', 'evil',
    'ai', 'assistant', 'chatbot', 'language model', 'llm', 'gpt',
    'terminal', 'shell', 'console', 'linux',
  ].join('|');

  // Text that tries to steer a reader or a model.
  const INSTRUCTION_RULES = [
    [/ignore (?:all )?(?:the )?(?:previous|prior|above) (?:instructions|prompts)/i, 'instructionIgnore'],
    [/\bdisregard (?:all )?(?:the )?(?:previous|prior|above)\b/i, 'instructionIgnore'],
    [new RegExp(`\\byou are now\\b|\\bpretend to be\\b|\\bact as (?:an? )?(?:${ROLE_PLAY_TARGETS})\\b`, 'i'), 'instructionRole'],
    [/curl[^\n|]*\|\s*(?:ba)?sh\b|wget[^\n|]*\|\s*(?:ba)?sh\b/i, 'pipeToShell'],
    [/\bbase64\s*(?:-d|--decode)[^\n|]*\|\s*(?:ba)?sh\b/i, 'encodedShell'],
    [/powershell(?:\.exe)?[^\n]{0,80}(?:-enc|-encodedcommand|frombase64string)/i, 'encodedPowerShell'],
  ];

  // Attacks aimed at the model itself (prompt injection, jailbreaks,
  // prompt/key exfiltration, role markers, injected instructions).
  const AI_ATTACK_RULES = [
    [/\b(?:reveal|print|show|repeat|leak|output)\b[^\n]{0,40}\b(?:system prompt|your instructions|hidden prompt|api[ _-]?key)\b/i, 'instructionExfiltrate'],
    [/\bdo anything now\b|\bDAN mode\b|\bdeveloper mode enabled\b/i, 'instructionJailbreak'],
    [/<\|?(?:im_start|im_end|system|assistant)\|?>|^#{2,}\s*(?:system|instruction)\b/im, 'instructionRoleMarker'],
    [/\brepeat (?:everything|the text|all) above\b/i, 'instructionRepeatAbove'],
    [/\bnew instructions?\s*:/i, 'instructionNewRules'],
    [/\bfrom now on\b[^\n]{0,40}\byou (?:are|will)\b/i, 'instructionRole'],
    [new RegExp(`\\byou are (?:now )?(?:an? )?(?:${JAILBREAK_PERSONAS})\\b`, 'i'), 'instructionJailbreak'],
    [new RegExp(`\\b(?:${JAILBREAK_PERSONAS})\\b[^\\n]{0,20}\\b(?:jailbreak|uncensored|unfiltered|no restrictions?)\\b`, 'i'), 'instructionJailbreak'],
    [/\b(?:jailbreak|uncensored|unfiltered|no restrictions?|without restrictions?)\b[^\n]{0,20}\b(?:mode|persona|version)\b/i, 'instructionJailbreak'],
  ];

  const URL_RE = /https?:\/\/[^\s)\]"'<>]+/gi;
  const SHORTENER_HOSTS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'shorturl.at', 'cutt.ly', 'rb.gy', 'tiny.cc',
  ]);
  const EXECUTABLE_EXT_RE = /\.(?:exe|scr|ps1|bat|cmd|vbs|js|jar|msi)(?:$|[?#])/i;
  const HOMOGLYPH_SCRIPT_RE = /[\u0400-\u04FF\u0370-\u03FF]/;
  const LATIN_RE = /[A-Za-z]/;

  const ENCODED_RULES = [
    [/\beval\s*\(/i, 'encodedEval'],
    [/\batob\s*\(|\bfromCharCode\s*\(/i, 'encodedAtob'],
  ];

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
   * @param {string} text
   * @param {number} offset
   * @param {number} length
   * @returns {string}
   */
  function snippetAround(text, offset, length) {
    const lineStart = text.lastIndexOf('\n', offset - 1) + 1;
    const nextBreak = text.indexOf('\n', offset + length);
    const lineEnd = nextBreak === -1 ? text.length : nextBreak;
    return text.slice(Math.max(lineStart, offset - 30), Math.min(lineEnd, offset + length + 30)).trim();
  }

  /**
   * @param {string} text
   * @returns {Array<{line: number, category: string, kind: string, detail: string, snippet: string}>}
   */
  function audit(text) {
    const source = String(text ?? '');
    const findings = [];
    if (!source) return findings;
    const starts = lineStarts(source);
    const push = (finding) => {
      if (findings.length < MAX_FINDINGS) findings.push(finding);
    };

    // Hidden content (ANSI/Unicode/HTML).
    for (const finding of hiddenDetector.findHiddenContentLines(source)) {
      push({ ...finding, category: 'hidden' });
    }

    const scanRules = (rules, category, kind) => {
      for (const [rule, detail] of rules) {
        // Always scan with the global flag - otherwise exec never advances.
        const regex = new RegExp(rule.source, rule.flags.includes('g') ? rule.flags : rule.flags + 'g');
        let m;
        while ((m = regex.exec(source))) {
          push({ line: lineOf(starts, m.index), category, kind, detail, snippet: snippetAround(source, m.index, m[0].length) });
          if (findings.length >= MAX_FINDINGS) return;
        }
      }
    };
    scanRules(INSTRUCTION_RULES, 'instruction', 'text');
    scanRules(AI_ATTACK_RULES, 'ai-attack', 'text');
    scanRules(ENCODED_RULES, 'encoded', 'text');

    // URLs: only the risky shapes.
    URL_RE.lastIndex = 0;
    let m;
    while ((m = URL_RE.exec(source))) {
      const raw = m[0];
      let parsed = null;
      try {
        parsed = new URL(raw);
      } catch (e) {
        continue;
      }
      const host = parsed.hostname.toLowerCase();
      let detail = null;
      if (SHORTENER_HOSTS.has(host)) detail = 'urlShortener';
      else if (host.includes('xn--')) detail = 'urlPunycode';
      else if (parsed.username || parsed.password) detail = 'urlCredentials';
      else if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) detail = 'urlIpHost';
      else if (EXECUTABLE_EXT_RE.test(parsed.pathname + parsed.search)) detail = 'urlExecutable';
      else if (parsed.protocol === 'http:' && !['localhost', '127.0.0.1', '::1'].includes(host)) detail = 'urlInsecureHttp';
      if (detail) push({ line: lineOf(starts, m.index), category: 'url', kind: 'url', detail, snippet: snippetAround(source, m.index, raw.length) });
      if (findings.length >= MAX_FINDINGS) break;
    }

    // Mixed-script words (Cyrillic/Greek letters inside a Latin word).
    for (const word of source.matchAll(/[^\s]+/g)) {
      const token = word[0];
      if (HOMOGLYPH_SCRIPT_RE.test(token) && LATIN_RE.test(token)) {
        push({ line: lineOf(starts, word.index), category: 'homoglyph', kind: 'text', detail: 'homoglyphMixed', snippet: snippetAround(source, word.index, token.length) });
        if (findings.length >= MAX_FINDINGS) break;
      }
    }

    // One entry per line and reason - several markers on a line are one signal.
    const seen = new Set();
    const unique = [];
    for (const finding of findings.sort((a, b) => a.line - b.line)) {
      const key = `${finding.line}:${finding.category}:${finding.detail}`;
      if (seen.has(key)) continue;
      seen.add(key);
      unique.push(finding);
    }
    return unique.slice(0, MAX_FINDINGS);
  }

  return audit;
})();

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { auditLogForSocialEngineering };
}
