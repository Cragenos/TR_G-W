const fs = require('fs');
const path = require('path');
const { test, assertDeepEqual, assertTrue } = require('./assert.js');

const IPV4 = /\b\d{1,3}(?:\.\d{1,3}){3}\b/g;
// Keys and product names whose nearby dotted numbers are versions or
// compliance control IDs, not addresses.
const BENIGN_CONTEXT = [
  'cis', 'pci_dss', 'nist_800_53', 'tsc', 'hipaa', 'gdpr', 'soc_2', 'references',
  'version', 'platform', 'JRE', 'Java', 'Adoptium', 'kernel', 'OpenSearch',
  'Elasticsearch', 'MongoDB', 'Hibernate', 'WSL',
];

function isSafeRange(parts) {
  const [a, b] = parts;
  if (a === 127 || a === 10 || a === 0) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  if (a === 192 && b === 0 && parts[2] === 2) return true; // TEST-NET-1
  if (a === 198 && b === 51 && parts[2] === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && parts[2] === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast/reserved
  return false;
}

function publicAddresses(text) {
  const found = [];
  for (const m of text.matchAll(IPV4)) {
    const ip = m[0];
    const parts = ip.split('.').map(Number);
    if (parts.some((p) => p > 255)) continue;
    if (isSafeRange(parts)) continue;
    const before = text.slice(Math.max(0, m.index - 80), m.index);
    const after = text.slice(m.index + ip.length, m.index + ip.length + 1);
    if (after === '-' || after === '+' || after === '/' || /[0-9.]$/.test(before)) continue; // version suffix / longer dotted run
    if (BENIGN_CONTEXT.some((key) => before.includes(key))) continue;
    found.push(ip);
  }
  return found;
}

test('samples contain no public IP addresses', () => {
  const dir = path.join(__dirname, '..', 'samples');
  for (const file of fs.readdirSync(dir)) {
    const text = fs.readFileSync(path.join(dir, file), 'utf8');
    assertDeepEqual(publicAddresses(text), []);
  }
});

test('the sample guard has teeth (a planted public IP is found)', () => {
  const planted = 'Dec  6 21:52:49 web-01 sshd[1234]: Failed password for root from 8.8.8.8 port 4242 ssh2';
  assertDeepEqual(publicAddresses(planted), ['8.8.8.8']);
  assertDeepEqual(publicAddresses('host 10.0.0.5 and 127.0.0.1'), []);
});

// --- hard-coded secret guard ------------------------------------------------

const HARD_SECRET_PATTERNS = [
  ['private key', /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g],
  ['AWS access key', /\bAKIA[0-9A-Z]{16}\b/g],
  ['GitHub token', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g],
  ['OpenAI-style key', /\bsk-[A-Za-z0-9]{20,}\b/g],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{30,}\b/g],
  ['Slack token', /\bxox[aboprs]-[A-Za-z0-9-]{10,}\b/g],
  ['JWT', /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g],
  ['Basic auth', /\bBasic\s+[A-Za-z0-9+/=]{12,}/g],
  ['Bearer token', /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/g],
];

// Values that are deliberate documentation/test fixtures ("user:pass",
// sequential examples). A real credential never carries these markers.
const KNOWN_FAKE_SECRET = /(example|test|fake|dummy|sample|placeholder|1234567890|signature123|hunter2|s3cret|secret123|abc123|dXNlcjpwYXNz)/i;

function findHardSecrets(text) {
  const findings = [];
  for (const [name, regex] of HARD_SECRET_PATTERNS) {
    for (const match of text.matchAll(regex)) {
      if (name === 'private key') {
        const body = match[0].replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, '');
        // A real key body is long base64; short bodies are deliberate fixtures.
        if (body.length < 100) continue;
      }
      if (KNOWN_FAKE_SECRET.test(match[0])) continue;
      findings.push(`${name}: ${match[0].slice(0, 40)}`);
    }
  }
  return findings;
}

function projectFiles() {
  const out = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === '.git' || entry.name === '.superpowers' || entry.name === 'node_modules') continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else out.push(full);
    }
  };
  walk(path.join(__dirname, '..'));
  return out;
}

test('no tracked file contains a hard-coded secret', () => {
  for (const file of projectFiles()) {
    const text = fs.readFileSync(file, 'utf8');
    assertDeepEqual(findHardSecrets(text), []);
  }
});

test('the secret guard has teeth (planted credentials are found)', () => {
  // Built at runtime so this file itself stays clean for the guard.
  const aws = 'AKIA' + 'ABCDEFGHIJKLMNOP';
  assertDeepEqual(findHardSecrets(`const key = "${aws}";`), [`AWS access key: ${aws}`]);
  const pem = '-----BEGIN RSA PRIVATE KEY-----\n' + 'MIIEow'.repeat(30) + '\n-----END RSA PRIVATE KEY-----';
  assertTrue(findHardSecrets(pem).length === 1);
  const token = 'ghp_' + 'Zx9'.repeat(10);
  assertTrue(findHardSecrets(token).length === 1);
});
