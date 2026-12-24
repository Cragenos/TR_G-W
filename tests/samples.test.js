const fs = require('fs');
const path = require('path');
const { test, assertEqual, assertTrue } = require('./assert.js');
const { parseLogText } = require('../parser.js');
const { auditLogForSocialEngineering } = require('../soceng.js');

const SAMPLES_DIR = path.join(__dirname, '..', 'samples');

// A sample silently downgraded to plaintext must fail the guard.
const EXPECTED_SOURCES = {
  'access-log.log': 'access-log',
  'apache-error.log': 'apache',
  'cloudtrail.json': 'cloudtrail',
  'cri.log': 'cri',
  'docker-json.log': 'json',
  'envoy-access.log': 'envoy',
  'gelf.jsonl': 'gelf',
  'graylog-server.log': 'graylog-server',
  'haproxy.log': 'rsyslog',
  'hp-ilo.log': 'rsyslog',
  'dell-idrac.log': 'rsyslog',
  'k8s-audit.json': 'k8s-audit',
  'mysql-error.log': 'mysql',
  'nginx-error.log': 'nginx',
  'postgres.log': 'postgres',
  'stormshield.log': 'firewall',
  'suricata-eve.json': 'suricata',
  'wazuh-alerts.jsonl': 'wazuh',
  'windows-eventlog.xml': 'windows-eventlog',
  'zeek-conn.log': 'zeek',
  'zabbix-server.log': 'zabbix',
};

test('every sample log parses without leftover lines', () => {
  for (const file of fs.readdirSync(SAMPLES_DIR)) {
    const text = fs.readFileSync(path.join(SAMPLES_DIR, file), 'utf8');
    const { events, unparsed } = parseLogText(text);
    assertEqual(unparsed.length, 0);
    assertTrue(events.length > 0);
  }
});

test('the Wazuh sample trips only URL warnings, not role instructions', () => {
  // Its SCA benchmark descriptions mention plain http:// references and
  // systems that "act as a DHCP/DNS/NFS/LDAP" service - only the URLs are risky.
  const text = fs.readFileSync(path.join(SAMPLES_DIR, 'wazuh-alerts.jsonl'), 'utf8');
  const findings = auditLogForSocialEngineering(text);
  assertTrue(findings.every((finding) => finding.category === 'url'));
  assertTrue(findings.some((finding) => finding.detail === 'urlInsecureHttp'));
});

test('every sample keeps its expected format', () => {
  for (const file of fs.readdirSync(SAMPLES_DIR)) {
    const expected = EXPECTED_SOURCES[file];
    assertTrue(expected !== undefined, `no expectation for ${file}`);
    const text = fs.readFileSync(path.join(SAMPLES_DIR, file), 'utf8');
    const { events } = parseLogText(text);
    assertTrue(events.some((event) => event.source === expected), `${file} is not ${expected}`);
  }
});
