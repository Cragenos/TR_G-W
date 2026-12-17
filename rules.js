const SEVERITY_LABELS = {
  info: 'Informacja',
  notice: 'Uwaga',
  warning: 'Ostrzeżenie',
  critical: 'Krytyczne',
};

/**
 * Ordered explanation dictionary - first matching rule wins.
 * @type {Array<{groups?: string[], pattern?: RegExp, headline: string, detail: string, confidence: 'certain'|'likely'}>}
 */
const EXPLANATION_RULES = [];

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { SEVERITY_LABELS, EXPLANATION_RULES };
}
