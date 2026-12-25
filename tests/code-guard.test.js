const fs = require('fs');
const path = require('path');
const { test, assertDeepEqual } = require('./assert.js');

// Patterns that have no business in this app: it renders untrusted log text
// and must never execute it. Adding one of these should fail the suite.
const FORBIDDEN = [
  ['eval', /\beval\s*\(/],
  ['new Function', /new\s+Function\s*\(/],
  ['document.write', /document\s*\.\s*write\s*\(/],
  ['insertAdjacentHTML', /insertAdjacentHTML\s*\(/],
  ['inline event handler', /\son[a-z]+\s*=\s*["']/],
  ['javascript: url', /["'`]javascript\s*:/i],
  ['remote script or stylesheet', /<(?:script|link)[^>]+(?:src|href)\s*=\s*["']https?:/i],
  ['event handler via setAttribute', /setAttribute\s*\(\s*['"]on/i],
  // Telemetry / exfiltration channels: the app has none and must never gain one.
  ['beacon', /\bsendBeacon\b/],
  ['websocket', /new\s+WebSocket\s*\(/],
  ['event source', /new\s+EventSource\s*\(/],
  ['service worker', /serviceWorker\s*\.\s*register\s*\(/],
  ['indexed db', /\bindexedDB\b/],
  ['cookie write', /document\s*\.\s*cookie\s*=/],
  ['geolocation', /navigator\s*\.\s*geolocation\b/],
];

function scan(text) {
  const findings = [];
  for (const [name, regex] of FORBIDDEN) {
    const m = regex.exec(text);
    if (m) findings.push(`${name}: ${m[0].slice(0, 60)}`);
  }
  // innerHTML/outerHTML are fine for clearing, never for content.
  const htmlAssign = /\.(?:inner|outer)HTML\s*=\s*([^\n;]*)/.exec(text);
  if (htmlAssign && !/^(['"`])\s*\1\s*$/.test(htmlAssign[1].trim())) {
    findings.push(`non-empty HTML assignment: ${htmlAssign[0].slice(0, 60)}`);
  }
  return findings;
}

// Only executable/renderable assets are scanned - docs and log samples may
// mention dangerous syntax. The guard file itself lists the patterns.
const SCANNED_EXTENSIONS = ['.js', '.html', '.css'];
const SELF = path.basename(__filename);

function projectFiles() {
  const out = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === '.git' || entry.name === '.superpowers' || entry.name === 'node_modules') continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name !== SELF && SCANNED_EXTENSIONS.includes(path.extname(entry.name))) out.push(full);
    }
  };
  walk(path.join(__dirname, '..'));
  return out;
}

test('no source file contains an executable-code escape hatch', () => {
  for (const file of projectFiles()) {
    const text = fs.readFileSync(file, 'utf8');
    assertDeepEqual(scan(text), []);
  }
});

test('the code guard has teeth (planted escapes are found)', () => {
  assertDeepEqual(scan('const x = eval("1+1");'), ['eval: eval(']);
  assertDeepEqual(scan('el.innerHTML = userInput;'), ['non-empty HTML assignment: .innerHTML = userInput']);
  assertDeepEqual(scan('<button onclick="steal()">'), ['inline event handler:  onclick="']);
  assertDeepEqual(scan('<script src="https://evil.example/x.js"></script>'), ['remote script or stylesheet: <script src="https:']);
  assertDeepEqual(scan('location.href = "javascript:alert(1)";'), ['javascript: url: "javascript:']);
  assertDeepEqual(scan('navigator.sendBeacon("https://x", payload);'), ['beacon: sendBeacon']);
  assertDeepEqual(scan('const ws = new WebSocket("wss://x");'), ['websocket: new WebSocket(']);
  assertDeepEqual(scan('document.cookie = "a=b";'), ['cookie write: document.cookie =']);
  // Clearing the container stays allowed.
  assertDeepEqual(scan("el.innerHTML = '';"), []);
});

// CodeQL classifies a call with a sensitive string literal argument as a
// source of sensitive data; if its result reaches localStorage, the scanner
// reports CWE-312. saveMaskingSettings used to trip on flag('secrets', true).
const SENSITIVE_CALL_LITERAL = /\b\w+\s*\(\s*['"`](?:secret|secrets|token|tokens|password|passwords|credential|credentials|apiKey)['"`]\s*[,)]/g;

function sensitiveCallLiterals(text) {
  return [...text.matchAll(SENSITIVE_CALL_LITERAL)].map((match) => match[0]);
}

test('the masking settings sanitizer avoids sensitive literal call arguments', () => {
  const mask = fs.readFileSync(path.join(__dirname, '..', 'mask.js'), 'utf8');
  const body = /function sanitizeMaskingSettings\(value\) \{([\s\S]*?)\n\}/.exec(mask);
  assertDeepEqual(body ? sensitiveCallLiterals(body[1]) : ['missing function'], []);
  assertDeepEqual(sensitiveCallLiterals("flag('secrets', true);"), ["flag('secrets',"]);
});

// CodeQL's js/incomplete-url-substring-sanitization flags startsWith/includes
// with a domain-looking literal on URL-ish values. The Kubernetes audit parser
// used to prefix-match apiVersion against 'audit.k8s.io' instead of comparing
// the exact API group and version.
const URL_HOST_SUBSTRING_CHECK = /\b(?:apiVersion|host|hostname|url|uri|origin|referrer|endpoint)\b\s*\.\s*(?:startsWith|endsWith|includes|indexOf|lastIndexOf)\s*\(\s*(['"`])[^'"`\n]*[a-z0-9-]+\.[a-z][a-z0-9-]*[^'"`\n]*\1\s*\)/i;

function urlHostSubstringChecks(text) {
  return [...text.matchAll(new RegExp(URL_HOST_SUBSTRING_CHECK.source, 'gi'))].map((match) => match[0]);
}

test('runtime files avoid domain substring checks on URL or API version fields', () => {
  const { FILES } = require('../tools/verify-integrity.js');
  const root = path.join(__dirname, '..');
  for (const file of FILES.filter((name) => name.endsWith('.js'))) {
    assertDeepEqual(urlHostSubstringChecks(fs.readFileSync(path.join(root, file), 'utf8')), [], file);
  }
  assertDeepEqual(
    urlHostSubstringChecks("if (apiVersion.startsWith('audit.k8s.io')) return 'k8s-audit';"),
    ["apiVersion.startsWith('audit.k8s.io')"],
  );
  assertDeepEqual(
    urlHostSubstringChecks("if (url.includes('https://example.com/path')) {}"),
    ["url.includes('https://example.com/path')"],
  );
  assertDeepEqual(
    urlHostSubstringChecks("const group = apiVersion.split('/')[0]; if (group === 'audit.k8s.io') {}"),
    [],
  );
});
