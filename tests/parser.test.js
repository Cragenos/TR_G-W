const { test, assertEqual, assertDeepEqual, assertMatch, assertTrue } = require('./assert.js');
const {
  parseWazuhEvent,
  severityFromWazuhLevel,
  parseGelfEvent,
  parseRsyslogLine,
  parseGraylogServerLine,
  parseAccessLogLine,
  parseApplianceKvLine,
  parseCriLine,
  parseNginxErrorLine,
  parsePostgresLine,
  parseWindowsEventXml,
  parseMysqlLine,
  parseApacheErrorLine,
  parseEnvoyAccessLine,
  parseZabbixLine,
  detectFormat,
  parseLogText,
  parseLogTextChunked,
} = require('../parser.js');

const WAZUH_ALERT = {
  timestamp: '2026-12-06T21:51:34.907+0000',
  rule: { level: 3, description: 'Software protection service scheduled successfully.', id: '60642', firedtimes: 3, groups: ['windows', 'windows_application'] },
  agent: { id: '001', name: 'win-demo-01', ip: '127.0.0.1' },
  manager: { name: 'wazuh.manager' },
  id: '1796593894.1195142',
  decoder: { name: 'windows_eventchannel' },
  location: 'EventChannel',
};

test('wazuh: basic fields are extracted', () => {
  const ev = parseWazuhEvent(WAZUH_ALERT, JSON.stringify(WAZUH_ALERT));
  assertEqual(ev.source, 'wazuh');
  assertEqual(ev.host, 'win-demo-01');
  assertEqual(ev.rule.id, '60642');
  assertEqual(ev.rule.level, 3);
  assertEqual(ev.rule.scale, 'wazuh');
  assertDeepEqual(ev.rule.groups, ['windows', 'windows_application']);
  assertEqual(ev.time, '2026-12-06T21:51:34.907+00:00');
  assertEqual(ev.severity, 'info');
  assertEqual(ev.extra.firedtimes, 3);
});

test('wazuh: severity mapping follows the agreed scale', () => {
  assertEqual(severityFromWazuhLevel(0), 'info');
  assertEqual(severityFromWazuhLevel(3), 'info');
  assertEqual(severityFromWazuhLevel(4), 'notice');
  assertEqual(severityFromWazuhLevel(7), 'notice');
  assertEqual(severityFromWazuhLevel(8), 'warning');
  assertEqual(severityFromWazuhLevel(11), 'warning');
  assertEqual(severityFromWazuhLevel(12), 'critical');
  assertEqual(severityFromWazuhLevel(15), 'critical');
  assertEqual(severityFromWazuhLevel(null), 'info');
});

test('wazuh: extracts user and ip from data fields', () => {
  const ev = parseWazuhEvent({
    rule: { level: 10, groups: ['authentication_failed'] },
    data: { srcuser: 'root', srcip: '10.0.0.5' },
  }, 'raw');
  assertEqual(ev.user, 'root');
  assertEqual(ev.ip, '10.0.0.5');
  assertEqual(ev.severity, 'warning');
});

test('wazuh: tolerates missing fields', () => {
  const ev = parseWazuhEvent({ timestamp: '2026-12-06T21:51:34.907+0000' }, '{}');
  assertDeepEqual(ev.rule.groups, []);
  assertEqual(ev.rule.level, null);
  assertEqual(ev.severity, 'info');
  assertEqual(ev.message, '');
});

test('gelf: parsed from a JSON line', () => {
  const gelf = { version: '1.1', host: 'web-01', short_message: 'Backup failed', full_message: 'Backup failed with exit code 1', timestamp: 1765000000, level: 3, facility: 'cron' };
  const { events } = parseLogText(JSON.stringify(gelf));
  assertEqual(events.length, 1);
  assertEqual(events[0].source, 'gelf');
  assertEqual(events[0].host, 'web-01');
  assertEqual(events[0].message, 'Backup failed with exit code 1');
  assertEqual(events[0].severity, 'warning');
  assertEqual(events[0].time, '2025-12-06T05:46:40.000Z');
});

test('rsyslog: RFC3164 line', () => {
  const ev = parseRsyslogLine('Dec  6 21:52:49 web-01 sshd[1234]: Failed password for root from 10.0.0.5 port 4242 ssh2');
  assertEqual(ev.source, 'rsyslog');
  assertEqual(ev.host, 'web-01');
  assertEqual(ev.process, 'sshd');
  assertMatch(ev.message, /Failed password/);
});

test('rsyslog: year-less timestamps get the current year', () => {
  const ev = parseRsyslogLine('Dec  6 21:52:49 web-01 sshd[1234]: Failed password', new Date(2026, 11, 20));
  assertEqual(ev.time, new Date(2026, 11, 6, 21, 52, 49).toISOString());
});

test('rsyslog: a date in the future rolls back a year', () => {
  const ev = parseRsyslogLine('Dec 31 23:59:59 web-01 sshd[1]: x', new Date(2027, 0, 2));
  assertEqual(ev.time, new Date(2026, 11, 31, 23, 59, 59).toISOString());
});

test('windows event xml: single-line event is parsed', () => {
  const xml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID><Level>3</Level><TimeCreated SystemTime="2026-12-06T10:00:00.1234567Z"/><Computer>WIN-01</Computer></System><EventData><Data Name="TargetUserName">Administrator</Data><Data Name="IpAddress">10.0.0.5</Data></EventData></Event>';
  const ev = parseWindowsEventXml(xml);
  assertEqual(ev.source, 'windows-eventlog');
  assertEqual(ev.time, '2026-12-06T10:00:00.123Z');
  assertEqual(ev.host, 'WIN-01');
  assertEqual(ev.user, 'Administrator');
  assertEqual(ev.ip, '10.0.0.5');
  assertEqual(ev.severity, 'warning');
  assertTrue(ev.message.includes('4625'));
});

test('windows event xml: multi-line event joins into one event', () => {
  const text = [
    '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">',
    '  <System>',
    '    <EventID>4624</EventID>',
    '    <Computer>WIN-02</Computer>',
    '  </System>',
    '</Event>',
  ].join('\n');
  const { events, unparsed } = parseLogText(text);
  assertEqual(events.length, 1);
  assertEqual(events[0].host, 'WIN-02');
  assertEqual(unparsed.length, 0);
});

test('windows event xml: ordinary bracketed text is not taken', () => {
  assertEqual(parseWindowsEventXml('[INFO] boot'), null);
});

test('mysql: error log line', () => {
  const ev = parseMysqlLine('2026-12-06T10:00:00.123456+01:00 12 [ERROR] [MY-012345] [InnoDB] Tablespace is corrupted');
  assertEqual(ev.source, 'mysql');
  assertEqual(ev.severity, 'warning');
  assertEqual(ev.extra.threadId, 12);
  assertTrue(ev.message.includes('Tablespace is corrupted'));
  const note = parseMysqlLine('2026-12-06 10:00:00 0 [Note] mysqld: ready for connections');
  assertEqual(note.severity, 'info');
  assertEqual(parseMysqlLine('Dec  6 21:52:49 web-01 sshd[1]: x'), null);
});

test('suricata: eve json alert is parsed', () => {
  const line = '{"timestamp":"2026-12-06T10:00:00.123456+0000","flow_id":123,"event_type":"alert","src_ip":"203.0.113.5","src_port":1234,"dest_ip":"10.0.0.5","dest_port":443,"proto":"TCP","alert":{"action":"allowed","signature_id":2000000,"signature":"ET SCAN Potential SSH Scan","severity":2}}';
  const ev = parseLogText(line).events[0];
  assertEqual(ev.source, 'suricata');
  assertEqual(ev.ip, '203.0.113.5');
  assertEqual(ev.extra.dst, '10.0.0.5');
  assertEqual(ev.severity, 'warning');
  assertTrue(ev.message.includes('ET SCAN'));
});

test('apache error: log line with client and level', () => {
  const ev = parseApacheErrorLine('[Sun Dec 06 10:00:00.123456 2026] [core:error] [pid 1234:tid 5678] [client 10.0.0.5:1234] AH00037: Symbolic link not allowed: /x');
  assertEqual(ev.source, 'apache');
  assertEqual(ev.severity, 'warning');
  assertEqual(ev.ip, '10.0.0.5');
  assertEqual(ev.process, 'apache');
  assertTrue(ev.message.includes('Symbolic link not allowed'));
  assertEqual(parseApacheErrorLine('[INFO] boot'), null);
});

test('k8s audit: apiVersion must be the exact audit.k8s.io group and version', () => {
  const payload = (apiVersion) => JSON.stringify({
    kind: 'Event', apiVersion, requestReceivedTimestamp: '2026-12-06T10:00:00Z',
    user: { username: 'admin' }, sourceIPs: ['10.0.0.5'], verb: 'delete',
    objectRef: { resource: 'pods', namespace: 'prod', name: 'web-1' }, responseStatus: { code: 200 },
  });
  for (const version of ['audit.k8s.io/v1', 'audit.k8s.io/v1beta1', 'audit.k8s.io/v2alpha1']) {
    assertEqual(detectFormat(payload(version)), 'k8s-audit', version);
    assertEqual(parseLogText(payload(version)).events[0].source, 'k8s-audit', version);
  }
  for (const version of [
    'audit.k8s.io.evil/v1', 'evil-audit.k8s.io/v1', 'audit.k8s.io', 'audit.k8s.io/v1/extra',
    'audit.k8s.io/v1 ', 'audit.k8s.io/v', 'auditXk8s.io/v1',
  ]) {
    assertEqual(detectFormat(payload(version)), 'json', version);
    assertEqual(parseLogText(payload(version)).events[0].source, 'json', version);
  }
});

test('k8s audit: event json is mapped', () => {
  const line = '{"kind":"Event","apiVersion":"audit.k8s.io/v1","requestReceivedTimestamp":"2026-12-06T10:00:00.123456Z","user":{"username":"admin"},"sourceIPs":["10.0.0.5"],"verb":"delete","objectRef":{"resource":"pods","name":"web-1","namespace":"prod"},"responseStatus":{"code":200}}';
  const ev = parseLogText(line).events[0];
  assertEqual(ev.source, 'k8s-audit');
  assertEqual(ev.ip, '10.0.0.5');
  assertEqual(ev.user, 'admin');
  assertTrue(ev.message.includes('delete'));
  assertTrue(ev.message.includes('pods/prod/web-1'));
});

test('cloudtrail: api event json is mapped', () => {
  const line = '{"eventVersion":"1.05","userIdentity":{"type":"IAMUser","userName":"alice"},"eventTime":"2026-12-06T10:00:00Z","eventSource":"s3.amazonaws.com","eventName":"GetObject","awsRegion":"eu-west-1","sourceIPAddress":"203.0.113.5","errorCode":"AccessDenied","errorMessage":"denied"}';
  const ev = parseLogText(line).events[0];
  assertEqual(ev.source, 'cloudtrail');
  assertEqual(ev.ip, '203.0.113.5');
  assertEqual(ev.user, 'alice');
  assertEqual(ev.severity, 'warning');
  assertTrue(ev.message.includes('GetObject'));
});

test('zeek: tsv rows are parsed with the #fields header', () => {
  const text = [
    '#separator \\x09',
    '#path\tconn',
    '#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tconn_state',
    '#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tstring',
    '1700000000.123456\tC1\t10.0.0.5\t1234\t8.8.8.8\t53\tudp\tdns\tSF',
    '#close\t2026-12-06-10-00-00',
  ].join('\n');
  const { events, unparsed } = parseLogText(text);
  assertEqual(events.length, 1);
  assertEqual(unparsed.length, 0);
  assertEqual(events[0].source, 'zeek');
  assertEqual(events[0].ip, '10.0.0.5');
  assertEqual(events[0].extra.dst, '8.8.8.8');
  assertEqual(events[0].time, new Date(1700000000.123456 * 1000).toISOString());
});

test('envoy access log: parsed', () => {
  const ev = parseEnvoyAccessLine('[2026-12-06T10:00:00.123Z] "GET /api HTTP/1.1" 503 UF 0 123 45 2 "10.0.0.5" "curl/8" "uuid" "example.com" "10.0.0.9:8080" "http"');
  assertEqual(ev.source, 'envoy');
  assertEqual(ev.ip, '10.0.0.5');
  assertEqual(ev.severity, 'warning');
  assertEqual(ev.message, 'GET /api HTTP/1.1 - 503');
  assertEqual(ev.extra.dst, '10.0.0.9:8080');
  assertEqual(parseEnvoyAccessLine('[INFO] boot'), null);
});

test('zabbix: server log line', () => {
  const ev = parseZabbixLine('  1234:20261206:100000.123 Starting Zabbix Server. Zabbix 7.0.0.');
  assertEqual(ev.source, 'zabbix');
  assertEqual(ev.extra.pid, 1234);
  assertEqual(ev.time, new Date(2026, 11, 6, 10, 0, 0, 123).toISOString());
  assertTrue(ev.message.includes('Starting'));
  assertEqual(ev.severity, 'info');
  const failed = parseZabbixLine('  1234:20261206:100000.456 [Z3001] connection to database failed');
  assertEqual(failed.severity, 'warning');
  assertEqual(parseZabbixLine('Dec  6 21:52:49 web-01 sshd[1]: x'), null);
});

test('cri: kubernetes container log', () => {
  const ev = parseCriLine('2026-12-06T10:00:00.123456789Z stdout F GET / 200');
  assertEqual(ev.source, 'cri');
  assertEqual(ev.time, '2026-12-06T10:00:00.123Z');
  assertEqual(ev.extra.stream, 'stdout');
  assertEqual(ev.message, 'GET / 200');
});

test('nginx error log: parsed with severity', () => {
  const ev = parseNginxErrorLine('2026/12/06 10:00:00 [error] 1234#1234: *5678 open() "/x" failed (2: No such file or directory)');
  assertEqual(ev.source, 'nginx');
  assertEqual(ev.process, 'nginx');
  assertEqual(ev.severity, 'warning');
  assertTrue(ev.message.includes('open()'));
  const crit = parseNginxErrorLine('2026/12/06 10:00:00 [crit] 1#1: worker process exited');
  assertEqual(crit.severity, 'critical');
});

test('postgres: server log line', () => {
  const ev = parsePostgresLine('2026-12-06 10:00:00.123 CET [1234] ERROR:  relation "users" does not exist');
  assertEqual(ev.source, 'postgres');
  assertEqual(ev.severity, 'warning');
  assertEqual(ev.extra.pid, 1234);
  assertEqual(ev.extra.tz, 'CET');
  assertTrue(ev.message.includes('does not exist'));
  assertEqual(ev.time, new Date(2026, 11, 6, 10, 0, 0, 123).toISOString());
});

test('graylog server log: parsed', () => {
  const ev = parseGraylogServerLine('2026-12-06 17:44:43,684 INFO : org.graylog2.periodical.Periodicals - Starting [x] periodical');
  assertEqual(ev.source, 'graylog-server');
  assertEqual(ev.process, 'org.graylog2.periodical.Periodicals');
  assertEqual(ev.severity, 'info');
  assertEqual(ev.message, 'Starting [x] periodical');
});

test('detectFormat distinguishes inputs', () => {
  assertEqual(detectFormat('{"rule":{"level":3},"agent":{"name":"x"}}'), 'wazuh');
  assertEqual(detectFormat('{"version":"1.1","host":"a","short_message":"m"}'), 'gelf');
  assertEqual(detectFormat('Dec  6 21:52:49 web-01 sshd[1234]: msg'), 'rsyslog');
  assertEqual(detectFormat('2026-12-06 17:44:43,684 INFO : org.graylog2.X - msg'), 'graylog-server');
  assertEqual(detectFormat('po prostu linia tekstu'), 'plaintext');
});

test('detectFormat treats gelf with an empty host like eventFromJson does', () => {
  const line = JSON.stringify({ host: '', short_message: 'm', timestamp: 1765000000, level: 6 });
  assertEqual(detectFormat(line), 'gelf');
  const { events } = parseLogText(line);
  assertEqual(events.length, 1);
  assertEqual(events[0].source, 'gelf');
});

test('multi-line pretty-printed JSON is joined into one event', () => {
  const text = '{\n  "rule": {"level": 12, "groups": ["x"]},\n  "agent": {"name": "A"}\n}';
  const { events, unparsed } = parseLogText(text);
  assertEqual(events.length, 1);
  assertEqual(events[0].source, 'wazuh');
  assertEqual(events[0].severity, 'critical');
  assertEqual(unparsed.length, 0);
});

test('broken lines do not kill the rest', () => {
  const text = '{"rule":{"level":3},"agent":{"name":"A"}}\n{ to nie json\n{"rule":{"level":5},"agent":{"name":"B"}}';
  const { events, unparsed } = parseLogText(text);
  assertEqual(events.length, 2);
  assertEqual(unparsed.length, 1);
});

test('json: valid JSON followed by trailing text does not swallow next lines', () => {
  const text = '{"rule":{"level":3,"description":"x","id":"1"},"agent":{"name":"A"},"manager":{"name":"m"}} trailing'
    + '\nDec  6 21:52:49 web-01 sshd[1234]: Failed password for root'
    + '\n2026-12-06 10:00:00,123 WARN : pl.App - Blad';
  const { events, unparsed } = parseLogText(text);
  assertEqual(events.length, 3);
  assertEqual(events[0].source, 'wazuh');
  assertEqual(events[1].source, 'rsyslog');
  assertEqual(events[2].source, 'graylog-server');
  assertTrue(unparsed.some((line) => line.includes('trailing')));
});

test('bracket-prefixed plain lines do not swallow the following line', () => {
  const { events, unparsed } = parseLogText('[INFO] boot\nplain line');
  assertEqual(events.length, 2);
  assertEqual(events[0].message, '[INFO] boot');
  assertEqual(events[1].message, 'plain line');
  assertEqual(unparsed.length, 0);
});

test('pretty-printed JSON larger than the accumulation cap still becomes one event', () => {
  const obj = { rule: { level: 3 }, agent: { name: 'A' }, big: Array.from({ length: 5200 }, (_, i) => i) };
  const { events, unparsed } = parseLogText(JSON.stringify(obj, null, 2));
  assertEqual(events.length, 1);
  assertEqual(events[0].source, 'wazuh');
  assertEqual(events[0].host, 'A');
  assertEqual(unparsed.length, 0);
});

test('wazuh: empty full_log falls back to the rule description', () => {
  const ev = parseWazuhEvent({ rule: { level: 3, description: 'Failed password for root' }, full_log: '' }, '{}');
  assertEqual(ev.message, 'Failed password for root');
});

test('stormshield: kv firewall log is parsed', () => {
  const line = '2026-12-06T10:00:00+01:00 FW-01 stormshield.network[1234]: id=firewall sn=0123456789 time="2026-12-06 10:00:00" fw="192.168.1.254" pri=5 src="10.0.0.5" dst="8.8.8.8" proto="tcp" sport="1234" dport="443" type="filter" action="block" msg="Connection blocked"';
  const ev = parseApplianceKvLine(line);
  assertEqual(ev.source, 'firewall');
  assertEqual(ev.host, 'FW-01');
  assertEqual(ev.ip, '10.0.0.5');
  assertEqual(ev.severity, 'notice');
  assertEqual(ev.message, 'Connection blocked');
  assertEqual(ev.extra.dst, '8.8.8.8');
  assertEqual(ev.extra.dport, '443');
  assertEqual(ev.extra.action, 'block');
  assertEqual(ev.rule.groups.includes('firewall'), true);
  assertEqual(ev.time, '2026-12-06T09:00:00.000Z');
});

test('firewall kv: Fortinet-style aliases are mapped', () => {
  const line = 'date=2026-12-06 time=10:00:00 devname="FG-100" devid="FG100F" logid="0000000013" type="traffic" srcip=10.0.0.5 dstip=8.8.8.8 srcport=1234 dstport=443 proto=6 action="deny" policyid=7 msg="traffic denied"';
  const ev = parseApplianceKvLine(line);
  assertEqual(ev.source, 'firewall');
  assertEqual(ev.host, 'FG-100');
  assertEqual(ev.ip, '10.0.0.5');
  assertEqual(ev.extra.dst, '8.8.8.8');
  assertEqual(ev.extra.dport, '443');
  assertEqual(ev.extra.action, 'deny');
  assertEqual(ev.time, new Date('2026-12-06T10:00:00').toISOString());
});

test('firewall kv: uppercase iptables/UFW fields work too', () => {
  const line = '[UFW BLOCK] IN=eth0 OUT= SRC=10.0.0.5 DST=8.8.8.8 LEN=60 PROTO=TCP SPT=1234 DPT=443';
  const ev = parseApplianceKvLine(line);
  assertEqual(ev.source, 'firewall');
  assertEqual(ev.ip, '10.0.0.5');
  assertEqual(ev.extra.dport, '443');
  assertEqual(ev.extra.proto, 'TCP');
});

test('stormshield: ordinary text with equals signs is not hijacked', () => {
  assertEqual(parseApplianceKvLine('Dec  6 21:52:49 web-01 sshd[1234]: Failed password for root'), null);
  assertEqual(parseApplianceKvLine('config a=1 b=2 c=3'), null);
});

test('access log: common format is parsed', () => {
  const ev = parseAccessLogLine('127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326');
  assertEqual(ev.source, 'access-log');
  assertEqual(ev.ip, '127.0.0.1');
  assertEqual(ev.user, 'frank');
  assertEqual(ev.time, '2000-10-10T20:55:36.000Z');
  assertEqual(ev.message, 'GET /apache_pb.gif HTTP/1.0 - 200');
  assertEqual(ev.extra.status, 200);
  assertEqual(ev.extra.bytes, 2326);
  assertEqual(ev.severity, 'info');
});

test('access log: combined format keeps referrer and user agent', () => {
  const ev = parseAccessLogLine('10.0.0.5 - - [06/Dec/2026:21:52:49 +0100] "POST /login HTTP/1.1" 401 12 "http://ref.example/x" "Mozilla/5.0"');
  assertEqual(ev.user, null);
  assertEqual(ev.extra.status, 401);
  assertEqual(ev.extra.referrer, 'http://ref.example/x');
  assertEqual(ev.extra.userAgent, 'Mozilla/5.0');
  assertEqual(ev.severity, 'notice');
});

test('access log: server errors are warnings and dash sizes are ignored', () => {
  const ev = parseAccessLogLine('10.0.0.5 - - [06/Dec/2026:21:52:49 +0100] "GET /x HTTP/1.1" 503 -');
  assertEqual(ev.severity, 'warning');
  assertEqual(ev.extra.bytes, undefined);
});

test('access log: other lines are not taken', () => {
  assertEqual(parseAccessLogLine('Dec  6 21:52:49 web-01 sshd[1234]: Failed password'), null);
  assertEqual(parseAccessLogLine('2026-12-06 17:44:43,684 INFO : org.graylog2.X - msg'), null);
});

test('parseLogText handles access log lines next to other formats', () => {
  const { events, unparsed } = parseLogText('127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET /a HTTP/1.0" 200 1\nDec  6 21:52:49 web-01 sshd[1234]: Failed password');
  assertEqual(events.length, 2);
  assertEqual(events[0].source, 'access-log');
  assertEqual(events[1].source, 'rsyslog');
  assertEqual(unparsed.length, 0);
});

test('detectFormat recognizes access log lines', () => {
  assertEqual(detectFormat('127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET /a HTTP/1.0" 200 1'), 'access-log');
});

test('json: generic json lines map common fields', () => {
  const { events } = parseLogText('{"level":"error","msg":"boom","time":"2026-12-06T10:00:00Z","host":"web-01"}');
  const ev = events[0];
  assertEqual(ev.source, 'json');
  assertEqual(ev.message, 'boom');
  assertEqual(ev.host, 'web-01');
  assertEqual(ev.severity, 'warning');
  assertEqual(ev.time, '2026-12-06T10:00:00.000Z');
});

test('json: epoch timestamps work in seconds and milliseconds', () => {
  const seconds = parseLogText('{"ts":1700000000,"msg":"a"}').events[0];
  assertEqual(seconds.time, new Date(1700000000000).toISOString());
  const millis = parseLogText('{"ts":1700000000000,"msg":"a"}').events[0];
  assertEqual(millis.time, new Date(1700000000000).toISOString());
});

test('json: docker style lines use the log field', () => {
  const ev = parseLogText('{"log":"GET / 200\\n","stream":"stdout","time":"2026-12-06T10:00:00Z"}').events[0];
  assertEqual(ev.source, 'json');
  assertEqual(ev.message, 'GET / 200');
  assertEqual(ev.time, '2026-12-06T10:00:00.000Z');
  assertEqual(ev.extra.stream, 'stdout');
});

test('json: journald style uppercase fields are mapped', () => {
  const ev = parseLogText('{"MESSAGE":"Failed to start","PRIORITY":"3","_HOSTNAME":"web-01","__REALTIME_TIMESTAMP":"1700000000000000"}').events[0];
  assertEqual(ev.message, 'Failed to start');
  assertEqual(ev.host, 'web-01');
  assertEqual(ev.severity, 'warning');
  assertEqual(ev.time, new Date(1700000000000).toISOString());
});

test('json: winlogbeat host objects use their name', () => {
  const ev = parseLogText('{"@timestamp":"2026-12-06T10:00:00Z","host":{"name":"WIN-01"},"message":"audit"}').events[0];
  assertEqual(ev.host, 'WIN-01');
  assertEqual(ev.message, 'audit');
});

test('json: unknown json objects keep the raw line as the message', () => {
  const ev = parseLogText('{"foo":1}').events[0];
  assertEqual(ev.source, 'json');
  assertEqual(ev.message, '{"foo":1}');
  assertEqual(ev.raw, '{"foo":1}');
});

test('json: numeric priority maps to a severity and stays in the rule level', () => {
  const ev = parseLogText('{"priority":5,"message":"x"}').events[0];
  assertEqual(ev.severity, 'notice');
  assertEqual(ev.rule.level, 5);
});

test('detectFormat recognizes generic json', () => {
  assertEqual(detectFormat('{"foo":1}'), 'json');
});

test('gelf: invalid numeric timestamp does not throw', () => {
  const ev = parseGelfEvent({ version: '1.1', host: 'h', short_message: 'm', timestamp: 1e20 }, '{}');
  assertEqual(ev.source, 'gelf');
  assertEqual(ev.time, null);
});

test('gelf: non-date timestamp string is preserved as raw text', () => {
  const ev = parseGelfEvent({ version: '1.1', host: 'h', short_message: 'm', timestamp: 'not-a-date' }, '{}');
  assertEqual(ev.time, 'not-a-date');
});

test('polish characters survive parsing', () => {
  const { events } = parseLogText('2026-12-06 17:44:43,684 INFO : org.graylog2.X - Zażółć gęślą jaźń');
  assertEqual(events[0].message, 'Zażółć gęślą jaźń');
});

test('syslog-looking line without a tag still becomes an event', () => {
  const { events } = parseLogText('Dec  6 21:52:49 web-01 kernel panic');
  assertEqual(events.length, 1);
  assertEqual(events[0].source, 'rsyslog');
  assertEqual(events[0].message, 'kernel panic');
});

test('graylog line with polish logger name is parsed, not dropped', () => {
  const { events } = parseLogText('2026-12-06 10:00:00,123 WARN : pl.app.Usługa - Wystąpił błąd');
  assertEqual(events.length, 1);
  assertEqual(events[0].source, 'graylog-server');
  assertEqual(events[0].severity, 'warning');
});

test('pretty-printed JSON array of alerts joins into separate events', () => {
  const text = '[\n  ' + JSON.stringify({ rule: { level: 3 }, agent: { name: 'A' } }) + ',\n  ' + JSON.stringify({ rule: { level: 5 }, agent: { name: 'B' } }) + '\n]';
  const { events, unparsed } = parseLogText(text);
  assertEqual(events.length, 2);
  assertEqual(unparsed.length, 0);
  assertEqual(events[1].host, 'B');
});

test('multi-line JSON with brackets and escaped quotes inside strings still balances', () => {
  const obj = {
    rule: { level: 3, description: 'quote " and } brace' },
    agent: { name: 'A' },
    full_log: 'text with \\ and "quoted } { stuff"',
  };
  const { events, unparsed } = parseLogText(JSON.stringify(obj, null, 2));
  assertEqual(events.length, 1);
  assertEqual(unparsed.length, 0);
  assertEqual(events[0].host, 'A');
});

test('Caused by and ... N more lines join the previous event', () => {
  const text = 'java.lang.RuntimeException: boom\nCaused by: java.io.IOException: disk\n... 3 more';
  const { events } = parseLogText(text);
  assertEqual(events.length, 1);
  assertMatch(events[0].message, /Caused by: java\.io\.IOException/);
  assertMatch(events[0].message, /\.\.\. 3 more/);
});

test('lines starting with digits or capitals but not syslog stay plaintext', () => {
  const { events } = parseLogText('2026 was a good year\nSomething happened at startup');
  assertEqual(events.length, 2);
  assertEqual(events[0].source, 'plaintext');
  assertEqual(events[1].source, 'plaintext');
  assertEqual(events[1].message, 'Something happened at startup');
});

test('very long pretty-printed JSON object stays one event', () => {
  const obj = { rule: { level: 3 }, agent: { name: 'A' }, big: Array.from({ length: 700 }, (_, i) => i) };
  const { events, unparsed } = parseLogText(JSON.stringify(obj, null, 2));
  assertEqual(events.length, 1);
  assertEqual(unparsed.length, 0);
});

test('unclosed json garbage is cheap and lands whole in unparsed', () => {
  const text = Array.from({ length: 3000 }, () => '{ broken').join('\n');
  const t0 = Date.now();
  const { events, unparsed } = parseLogText(text);
  const elapsed = Date.now() - t0;
  assertEqual(events.length, 0);
  assertEqual(unparsed.length, 1);
  assertTrue(elapsed < 2000, `took ${elapsed}ms`);
});

test('indented stack trace lines join the previous event', () => {
  const text = 'Exception in thread "main" java.lang.IllegalStateException: boom\n\tat com.example.Main.run(Main.java:42)\n\tat com.example.Main.main(Main.java:10)';
  const { events } = parseLogText(text);
  assertEqual(events.length, 1);
  assertMatch(events[0].message, /IllegalStateException/);
  assertMatch(events[0].message, /Main\.run/);
  assertMatch(events[0].raw, /Main\.main/);
});

test('parseLogTextChunked matches the sync parser and yields between chunks', async () => {
  const text = Array.from({ length: 20000 }, (_, i) => `Dec  6 10:00:00 host${i} sshd[1]: msg ${i}`).join('\n');
  const sync = parseLogText(text);
  let timerFired = false;
  const pending = parseLogTextChunked(text).then((result) => ({ result, fired: timerFired }));
  setTimeout(() => { timerFired = true; }, 0);
  const { result, fired } = await pending;
  assertEqual(result.events.length, sync.events.length);
  assertEqual(result.events.length, 20000);
  assertEqual(result.unparsed.length, 0);
  assertEqual(fired, true);
});

test('parseLogText handles 100k mixed lines without losing any', () => {
  const lines = [];
  for (let i = 0; i < 100000; i++) {
    const mod = i % 5;
    if (mod === 0) {
      lines.push(JSON.stringify({
        ...WAZUH_ALERT,
        timestamp: `2026-12-06T21:${String(Math.floor(i / 60) % 60).padStart(2, '0')}:${String(i % 60).padStart(2, '0')}.000+0000`,
      }));
    } else if (mod === 1) {
      lines.push(`2026-12-06 17:${String(i % 60).padStart(2, '0')}:43,684 INFO : org.graylog2.X - message ${i}`);
    } else {
      lines.push(`Dec  6 21:52:${String(i % 60).padStart(2, '0')} host-${i % 10} sshd[${i}]: Failed password for root from 10.0.0.${i % 255} port 4242 ssh2`);
    }
  }
  const t0 = Date.now();
  const { events, unparsed } = parseLogText(lines.join('\n'));
  const elapsed = Date.now() - t0;
  assertEqual(events.length, 100000);
  assertEqual(unparsed.length, 0);
  assertEqual(events.filter((e) => e.source === 'wazuh').length, 20000);
  assertEqual(events.filter((e) => e.source === 'graylog-server').length, 20000);
  assertEqual(events.filter((e) => e.source === 'rsyslog').length, 60000);
  assertTrue(elapsed < 5000, `took ${elapsed}ms`);
});
