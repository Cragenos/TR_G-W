const fs = require('fs');
const path = require('path');
const { test, assertDeepEqual } = require('./assert.js');

/**
 * Every visible form control needs an accessible name: aria-label(ledby),
 * a <label for="id"> or a wrapping <label>.
 * @param {string} html
 * @returns {string[]} offending tag snippets
 */
function unlabeledControls(html) {
  const problems = [];
  const controlRe = /<(input|select|textarea)\b[^>]*>/g;
  let match;
  while ((match = controlRe.exec(html))) {
    const tag = match[0];
    if (/type="hidden"/.test(tag)) continue;
    if (/aria-label(?:ledby)?=/.test(tag)) continue;
    const idMatch = /\bid="([^"]+)"/.exec(tag);
    if (idMatch) {
      const forRe = new RegExp(`<label[^>]*\\bfor="${idMatch[1]}"`);
      if (forRe.test(html)) continue;
    }
    // Wrapped in a label? Nearest label must open before and close after.
    const before = html.lastIndexOf('<label', match.index);
    const closedBefore = html.lastIndexOf('</label>', match.index);
    const closeAfter = html.indexOf('</label>', match.index);
    if (before > closedBefore && closeAfter !== -1) continue;
    problems.push(tag.slice(0, 80));
  }
  return problems;
}

/**
 * Remove markup and return the remaining visible text. Repeats until stable:
 * one pass of a tag regex can leave a tag behind on crafted nesting
 * (js/incomplete-multi-character-sanitization).
 * @param {string} html
 * @returns {string}
 */
function visibleText(html) {
  let current = html;
  let previous;
  do {
    previous = current;
    current = current.replace(/<[^>]*>/g, '');
  } while (current !== previous);
  return current.trim();
}

/**
 * Buttons need visible text or an aria-label.
 * @param {string} html
 * @returns {string[]}
 */
function unnamedButtons(html) {
  const problems = [];
  const buttonRe = /<button\b[^>]*>([\s\S]*?)<\/button>/g;
  let match;
  while ((match = buttonRe.exec(html))) {
    const open = match[0].slice(0, match[0].indexOf('>') + 1);
    if (/aria-label=/.test(open)) continue;
    const text = visibleText(match[1]);
    if (!text) problems.push(open.slice(0, 80));
  }
  return problems;
}

test('every form control in index.html has an accessible name', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  assertDeepEqual(unlabeledControls(html), []);
});

test('every button in index.html has text or an aria-label', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  assertDeepEqual(unnamedButtons(html), []);
});

test('the a11y guards have teeth', () => {
  assertDeepEqual(unlabeledControls('<input type="text">'), ['<input type="text">']);
  assertDeepEqual(unlabeledControls('<label for="x">X</label><input id="x">'), []);
  assertDeepEqual(unlabeledControls('<label>X <input type="text"></label>'), []);
  assertDeepEqual(unlabeledControls('<input aria-label="X">'), []);
  assertDeepEqual(unnamedButtons('<button type="button"></button>'), ['<button type="button">']);
  assertDeepEqual(unnamedButtons('<button aria-label="X">×</button>'), []);
});
