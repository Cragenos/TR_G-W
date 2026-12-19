const fs = require('fs');
const path = require('path');
const { test, assertDeepEqual } = require('./assert.js');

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
