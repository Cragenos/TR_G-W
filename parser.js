/**
 * @typedef {'info'|'notice'|'warning'|'critical'} Severity
 *
 * @typedef {Object} LogEvent
 * @property {string|null} time        ISO 8601 (offset zachowany) lub null
 * @property {string|null} host
 * @property {'wazuh'|'gelf'|'rsyslog'|'graylog-server'|'plaintext'|'access-log'|'json'|'firewall'|'cri'|'nginx'|'postgres'|'windows-eventlog'|'mysql'|'suricata'|'apache'|'k8s-audit'|'cloudtrail'|'zeek'|'envoy'|'zabbix'} source
 * @property {string|null} user
 * @property {string|null} ip
 * @property {string|null} process
 * @property {{id: string|null, name: string|null, groups: string[], level: number|null, scale: 'wazuh'|'syslog'|null}} rule
 * @property {Severity} severity
 * @property {string} message
 * @property {string} raw
 * @property {Object<string, any>} extra
 */

/**
 * Loose shape of a parsed JSON log object.
 * @typedef {Record<string, any>} JsonObject
 */

/**
 * Map a Wazuh rule level (0-15) to a normalized severity.
 * 0-3 info, 4-7 notice, 8-11 warning, 12-15 critical.
 * @param {number|null} level
 * @returns {Severity}
 */
function severityFromWazuhLevel(level) {
  if (typeof level !== 'number' || Number.isNaN(level)) return 'info';
  if (level >= 12) return 'critical';
  if (level >= 8) return 'warning';
  if (level >= 4) return 'notice';
  return 'info';
}

/**
 * Map a syslog/GELF level (0-7) to a normalized severity.
 * 0-2 critical, 3-4 warning, 5 notice, 6-7 info.
 * @param {number|null} level
 * @returns {Severity}
 */
function severityFromSyslogLevel(level) {
  if (typeof level !== 'number' || Number.isNaN(level)) return 'info';
  if (level <= 2) return 'critical';
  if (level <= 4) return 'warning';
  if (level === 5) return 'notice';
  return 'info';
}

/**
 * @returns {LogEvent}
 */
function emptyEvent() {
  return {
    time: null,
    host: null,
    source: 'plaintext',
    user: null,
    ip: null,
    process: null,
    rule: { id: null, name: null, groups: [], level: null, scale: null },
    severity: 'info',
    message: '',
    raw: '',
    extra: {},
  };
}

function normalizeOffset(timestamp) {
  if (typeof timestamp !== 'string') return null;
  return timestamp.replace(/([+-]\d{2})(\d{2})$/, '$1:$2');
}

function isoFromEpochSeconds(seconds) {
  if (!Number.isFinite(seconds)) return null;
  const date = new Date(seconds * 1000);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

/**
 * @param {JsonObject} obj - parsed Wazuh alert JSON
 * @param {string} raw - the original line
 * @returns {LogEvent}
 */
function parseWazuhEvent(obj, raw) {
  const event = emptyEvent();
  const rule = obj.rule || {};
  event.source = 'wazuh';
  event.time = normalizeOffset(obj.timestamp);
  event.host = obj.agent?.name ?? obj.manager?.name ?? null;
  event.user = obj.data?.srcuser ?? obj.data?.dstuser ?? null;
  event.ip = obj.data?.srcip ?? obj.data?.dstip ?? null;
  event.process = obj.decoder?.name ?? null;
  event.rule = {
    id: rule.id != null ? String(rule.id) : null,
    name: rule.description ?? null,
    groups: Array.isArray(rule.groups) ? rule.groups : [],
    level: typeof rule.level === 'number' ? rule.level : null,
    scale: 'wazuh',
  };
  event.severity = severityFromWazuhLevel(event.rule.level);
  // An empty full_log must not hide the rule description (incident detection
  // and search both look at `message`).
  event.message = obj.full_log || rule.description || '';
  if (typeof rule.firedtimes === 'number') event.extra.firedtimes = rule.firedtimes;
  if (obj.location) event.extra.location = obj.location;
  event.raw = raw;
  return event;
}

/**
 * @param {JsonObject} obj - parsed GELF JSON
 * @param {string} raw
 * @returns {LogEvent}
 */
function parseGelfEvent(obj, raw) {
  const event = emptyEvent();
  event.source = 'gelf';
  event.host = obj.host ?? null;
  event.message = obj.full_message ?? obj.short_message ?? obj.message ?? '';
  if (typeof obj.timestamp === 'number') {
    event.time = isoFromEpochSeconds(obj.timestamp);
  } else if (typeof obj.timestamp === 'string') {
    event.time = normalizeOffset(obj.timestamp);
  }
  const level = typeof obj.level === 'number' ? obj.level : null;
  event.rule = { id: null, name: null, groups: [], level, scale: 'syslog' };
  event.severity = severityFromSyslogLevel(level);
  if (obj.facility) event.extra.facility = obj.facility;
  event.raw = raw;
  return event;
}

/**
 * RFC3164: "Dec  6 21:52:49 host tag[pid]: message" (tag optional)
 * The year is not in the line: assume the current year, rolling back a year
 * when that would put the entry in the future (a December log read in January).
 * @param {string} line
 * @param {Date} [now]
 * @returns {LogEvent|null}
 */
function parseRsyslogLine(line, now = new Date()) {
  const m = line.match(/^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}:\d{2}:\d{2}) (\S+) (?:([^\[:\s]+)(?:\[(\d+)\])?: )?(.*)$/);
  if (!m) return null;
  const event = emptyEvent();
  event.source = 'rsyslog';
  event.host = m[4];
  event.process = m[5] ?? null;
  event.message = m[7];
  event.extra.timestamp_raw = `${m[1]} ${m[2]} ${m[3]}`;
  if (m[6]) event.extra.pid = Number(m[6]);
  const month = ACCESS_MONTHS[m[1]];
  if (month) {
    const [hours, minutes, seconds] = m[3].split(':').map(Number);
    const date = new Date(now.getFullYear(), month - 1, Number(m[2]), hours, minutes, seconds);
    if (date.getTime() - now.getTime() > 24 * 60 * 60 * 1000) date.setFullYear(date.getFullYear() - 1);
    event.time = date.toISOString();
  }
  event.raw = line;
  return event;
}

const GRAYLOG_SERVER_LEVELS = { TRACE: 7, DEBUG: 7, INFO: 6, WARN: 4, ERROR: 3, FATAL: 2 };

/**
 * "2026-12-06 17:44:43,684 INFO : org.graylog2.X - message"
 * @param {string} line
 * @returns {LogEvent|null}
 */
function parseGraylogServerLine(line) {
  const m = line.match(/^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3}) (\w+)\s+: (\S+) - (.*)$/);
  if (!m) return null;
  const event = emptyEvent();
  event.source = 'graylog-server';
  event.time = m[1].replace(' ', 'T').replace(',', '.');
  const level = GRAYLOG_SERVER_LEVELS[m[2]] ?? 6;
  event.process = m[3];
  event.message = m[4];
  event.rule = { id: null, name: m[2], groups: [], level, scale: 'syslog' };
  event.severity = severityFromSyslogLevel(level);
  event.raw = line;
  return event;
}

const ACCESS_LOG_RE = /^(\S+) (\S+) (\S+) \[([^\]]+)\] "([^"]*)" (\d{3}|-) (\d+|-)(?: "([^"]*)" "([^"]*)")?/;
const ACCESS_MONTHS = { Jan: 1, Feb: 2, Mar: 3, Apr: 4, May: 5, Jun: 6, Jul: 7, Aug: 8, Sep: 9, Oct: 10, Nov: 11, Dec: 12 };

/**
 * Convert an Apache/nginx timestamp (`10/Oct/2000:13:55:36 -0700`) to ISO UTC.
 * @param {string} value
 * @returns {string|null}
 */
function parseAccessTime(value) {
  const m = /^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?: ([+-])(\d{2})(\d{2}))?$/.exec(value);
  if (!m) return null;
  const month = ACCESS_MONTHS[m[2]];
  if (!month) return null;
  const offset = m[7] ? `${m[7]}${m[8]}:${m[9]}` : 'Z';
  const date = new Date(`${m[3]}-${String(month).padStart(2, '0')}-${m[1]}T${m[4]}:${m[5]}:${m[6]}${offset}`);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

/**
 * Parse an Apache/nginx access log line (common or combined format).
 * @param {string} line
 * @returns {LogEvent|null}
 */
function parseAccessLogLine(line) {
  const m = ACCESS_LOG_RE.exec(String(line ?? ''));
  if (!m) return null;
  const event = emptyEvent();
  event.source = 'access-log';
  // vhosts sometimes log a hostname instead of a client address
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(m[1]) || m[1].includes(':')) event.ip = m[1];
  else event.host = m[1];
  event.user = m[3] !== '-' ? m[3] : null;
  event.time = parseAccessTime(m[4]);
  const status = m[6] !== '-' ? Number(m[6]) : null;
  const bytes = m[7] !== '-' ? Number(m[7]) : null;
  event.message = `${m[5]} - ${status ?? '?'}`;
  event.rule = { id: null, name: null, groups: ['web_access'], level: null, scale: null };
  event.severity = status === null ? 'info' : status >= 500 ? 'warning' : status >= 400 ? 'notice' : 'info';
  if (status !== null) event.extra.status = status;
  if (bytes !== null) event.extra.bytes = bytes;
  if (m[8]) event.extra.referrer = m[8];
  if (m[9]) event.extra.userAgent = m[9];
  event.raw = line;
  return event;
}

/**
 * @param {string} line
 * @returns {LogEvent}
 */
const KV_PAIR_RE = /(\w[\w.-]*)=("((?:[^"\\]|\\.)*)"|\S+)/g;

/**
 * Collect key=value pairs from an appliance-style log line.
 * @param {string} text
 * @returns {Record<string, string>}
 */
function parseKvPairs(text) {
  const pairs = {};
  KV_PAIR_RE.lastIndex = 0;
  let m;
  while ((m = KV_PAIR_RE.exec(text))) {
    const key = m[1].toLowerCase();
    if (!(key in pairs)) pairs[key] = m[3] !== undefined ? m[3] : m[2];
  }
  KV_PAIR_RE.lastIndex = 0;
  return pairs;
}

/**
 * Parse appliance key=value logs (e.g. Stormshield firewalls).
 * Conservative: needs a Stormshield marker or a firewall-shaped set of pairs.
 * @param {string} line
 * @returns {LogEvent|null}
 */
function parseApplianceKvLine(line) {
  const text = String(line ?? '');
  if (!text.includes('=')) return null;
  const stormshield = /stormshield/i.test(text);
  if (!stormshield && !/\bsrc(?:ip)?=/i.test(text)) return null;
  const pairs = parseKvPairs(text);
  const keys = Object.keys(pairs);
  // Different vendors use different names for the same fields.
  const src = pairs.src ?? pairs.srcip;
  const dst = pairs.dst ?? pairs.dstip;
  const dport = pairs.dport ?? pairs.dpt ?? pairs.dstport;
  const sport = pairs.sport ?? pairs.spt ?? pairs.srcport;
  const action = pairs.action ?? pairs.act;
  const proto = pairs.proto;
  const firewallish = src !== undefined && dst !== undefined
    && (proto !== undefined || dport !== undefined || action !== undefined);
  if (!stormshield && !(keys.length >= 4 && firewallish)) return null;

  const event = emptyEvent();
  event.source = 'firewall';
  const prefix = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:?\d{2}|Z)?)\s+(\S+)/.exec(text);
  if (prefix) {
    const normalized = normalizeOffset(prefix[1]);
    const parsed = new Date(normalized);
    event.time = Number.isNaN(parsed.getTime()) ? normalized : parsed.toISOString();
    if (!/stormshield/i.test(prefix[2]) && !prefix[2].includes('=')) event.host = prefix[2];
  }
  if (!event.time && pairs.time) {
    const stamp = pairs.date ? `${pairs.date}T${pairs.time}` : pairs.time;
    const parsed = new Date(stamp);
    if (!Number.isNaN(parsed.getTime())) event.time = parsed.toISOString();
  }
  if (!event.host && pairs.devname) event.host = pairs.devname;
  event.ip = src || null;
  event.user = pairs.user || pairs.srcname || null;
  event.process = stormshield ? 'stormshield' : (pairs.process || null);
  event.message = pairs.msg || action || text;
  const pri = Number(pairs.pri);
  event.rule = { id: null, name: null, groups: ['firewall'], level: Number.isFinite(pri) ? pri : null, scale: 'syslog' };
  event.severity = Number.isFinite(pri) ? severityFromSyslogLevel(pri) : 'info';
  if (dst !== undefined) event.extra.dst = dst;
  if (proto !== undefined) event.extra.proto = proto;
  if (dport !== undefined) event.extra.dport = dport;
  if (sport !== undefined) event.extra.sport = sport;
  if (action !== undefined) event.extra.action = action;
  if (pairs.fw !== undefined) event.extra.fw = pairs.fw;
  event.raw = line;
  return event;
}

const CRI_RE = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z) (\w+) ([FP]) (.*)$/;

/**
 * Kubernetes/containerd CRI: "2026-12-06T10:00:00.123456789Z stdout F message"
 * @param {string} line
 * @returns {LogEvent|null}
 */
function parseCriLine(line) {
  const m = CRI_RE.exec(String(line ?? ''));
  if (!m) return null;
  const event = emptyEvent();
  event.source = 'cri';
  // Nanoseconds are not a valid ISO fraction for every engine - keep millis.
  event.time = m[1].replace(/(\.\d{3})\d+Z$/, '$1Z');
  event.extra.stream = m[2];
  if (m[3] === 'P') event.extra.partial = true;
  event.message = m[4];
  event.raw = line;
  return event;
}

const NGINX_ERROR_RE = /^(\d{4}\/\d{2}\/\d{2} \d{2}:\d{2}:\d{2}) \[(\w+)\] (\d+)#(\d+): (?:\*\d+ )?(.*)$/;
const NGINX_LEVELS = {
  emerg: 'critical', alert: 'critical', crit: 'critical',
  error: 'warning', warn: 'notice', notice: 'info', info: 'info', debug: 'info',
};

/**
 * nginx error log: "2026/12/06 10:00:00 [error] 1234#1234: *5678 open() ..."
 * @param {string} line
 * @returns {LogEvent|null}
 */
function parseNginxErrorLine(line) {
  const m = NGINX_ERROR_RE.exec(String(line ?? ''));
  if (!m) return null;
  const event = emptyEvent();
  event.source = 'nginx';
  const parsed = new Date(m[1].replace(/\//g, '-').replace(' ', 'T'));
  event.time = Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
  event.process = 'nginx';
  event.extra.pid = Number(m[3]);
  event.rule = { id: null, name: m[2], groups: [], level: null, scale: null };
  event.severity = NGINX_LEVELS[m[2].toLowerCase()] || 'info';
  event.message = m[5];
  event.raw = line;
  return event;
}

const POSTGRES_RE = /^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?(?: [A-Z]{3,4})?) \[(\d+)\] (\w+):\s+(.*)$/;
const POSTGRES_LEVELS = {
  PANIC: 'critical', FATAL: 'critical', ERROR: 'warning',
  WARNING: 'notice', LOG: 'info', INFO: 'info', NOTICE: 'info', DEBUG: 'info',
  STATEMENT: 'info', HINT: 'info', DETAIL: 'info', CONTEXT: 'info',
};

/**
 * PostgreSQL server log: "2026-12-06 10:00:00.123 CET [1234] ERROR:  message"
 * @param {string} line
 * @returns {LogEvent|null}
 */
function parsePostgresLine(line) {
  const m = POSTGRES_RE.exec(String(line ?? ''));
  if (!m) return null;
  const event = emptyEvent();
  event.source = 'postgres';
  const withTz = /^(.*?) ([A-Z]{3,4})$/.exec(m[1]);
  const stamp = (withTz ? withTz[1] : m[1]).replace(' ', 'T');
  const parsed = new Date(stamp);
  event.time = Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
  if (withTz) event.extra.tz = withTz[2];
  event.extra.pid = Number(m[2]);
  event.rule = { id: null, name: m[3], groups: [], level: null, scale: null };
  event.severity = POSTGRES_LEVELS[m[3].toUpperCase()] || 'info';
  event.message = m[4];
  event.raw = line;
  return event;
}

const WINDOWS_LEVELS = { 1: 'critical', 2: 'warning', 3: 'warning', 4: 'info', 5: 'info' };

/**
 * Windows Event Log XML (wevtutil / Get-WinEvent -Format XML), single event
 * possibly spread over several lines.
 * @param {string} xml
 * @returns {LogEvent|null}
 */
function parseWindowsEventXml(xml) {
  const text = String(xml ?? '');
  if (!/<Event[\s>]/i.test(text) || !/<System>/i.test(text)) return null;
  const pick = (re) => {
    const m = re.exec(text);
    return m ? m[1] : null;
  };
  const event = emptyEvent();
  event.source = 'windows-eventlog';
  const systemTime = pick(/<TimeCreated[^>]*SystemTime="([^"]+)"/i);
  if (systemTime) {
    // Windows keeps 7 fractional digits - ISO 8601 in JS wants 3.
    const normalized = systemTime.replace(/(\.\d{3})\d+/, '$1');
    const parsed = new Date(normalized);
    event.time = Number.isNaN(parsed.getTime()) ? normalized : parsed.toISOString();
  }
  event.host = pick(/<Computer>([^<]*)<\/Computer>/i);
  const provider = pick(/<Provider[^>]*Name="([^"]+)"/i);
  const eventId = pick(/<EventID[^>]*>(\d+)<\/EventID>/i);
  const level = Number(pick(/<Level>(\d+)<\/Level>/i));
  event.severity = WINDOWS_LEVELS[level] || 'info';
  event.rule = {
    id: eventId,
    name: provider,
    groups: ['windows_eventlog'],
    level: Number.isFinite(level) ? level : null,
    scale: null,
  };
  event.message = provider ? `${provider} - EventID ${eventId ?? '?'}` : `Windows Event ${eventId ?? '?'}`;
  const data = {};
  for (const m of text.matchAll(/<Data\s+Name="([^"]+)">([^<]*)<\/Data>/gi)) data[m[1]] = m[2];
  event.user = data.TargetUserName || data.SubjectUserName || null;
  const address = data.IpAddress || data.SourceIp || null;
  if (address && address !== '-' && /^[0-9a-f:.]+$/i.test(address)) event.ip = address;
  for (const key of ['EventType', 'Status', 'LogonType', 'ProcessName']) {
    if (data[key] !== undefined) event.extra[key] = data[key];
  }
  event.raw = text;
  return event;
}

const MYSQL_RE = /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\d+)\s+\[(\w+)\]\s+(.*)$/;
const MYSQL_LEVELS = { ERROR: 'warning', Warning: 'notice', Note: 'info', System: 'info' };

/**
 * MySQL/MariaDB error log: "2026-12-06T10:00:00Z 12 [ERROR] [MY-...] message"
 * @param {string} line
 * @returns {LogEvent|null}
 */
function parseMysqlLine(line) {
  const m = MYSQL_RE.exec(String(line ?? ''));
  if (!m) return null;
  const event = emptyEvent();
  event.source = 'mysql';
  const stamp = m[1].replace(' ', 'T');
  const parsed = new Date(stamp);
  event.time = Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
  event.extra.threadId = Number(m[2]);
  event.rule = { id: null, name: m[3], groups: [], level: null, scale: null };
  event.severity = MYSQL_LEVELS[m[3]] || 'info';
  event.message = m[4];
  event.raw = line;
  return event;
}

const APACHE_ERROR_RE = /^\[([^\]]+)\] \[([^\]]+)\](?: \[pid (\d+)(?::tid \d+)?\])?(?: \[client ([^\]:]+)(?::\d+)?\])? (.*)$/;
const APACHE_DATE_RE = /^[A-Z][a-z]{2} ([A-Z][a-z]{2}) (\d{2}) (\d{2}):(\d{2}):(\d{2})(?:\.\d+)? (\d{4})$/;

/**
 * Apache error log: "[Sun Dec 06 10:00:00.123456 2026] [core:error] [pid …] [client …] message"
 * @param {string} line
 * @returns {LogEvent|null}
 */
function parseApacheErrorLine(line) {
  const m = APACHE_ERROR_RE.exec(String(line ?? ''));
  if (!m) return null;
  const dateMatch = APACHE_DATE_RE.exec(m[1]);
  if (!dateMatch) return null;
  const month = ACCESS_MONTHS[dateMatch[1]];
  if (!month) return null;
  const event = emptyEvent();
  event.source = 'apache';
  const date = new Date(Number(dateMatch[6]), month - 1, Number(dateMatch[2]), Number(dateMatch[3]), Number(dateMatch[4]), Number(dateMatch[5]));
  event.time = Number.isNaN(date.getTime()) ? null : date.toISOString();
  const levelText = m[2].includes(':') ? m[2].split(':').pop() : m[2];
  const level = levelText.toLowerCase();
  event.severity = level === 'error' ? 'warning'
    : (level === 'crit' || level === 'alert' || level === 'emerg') ? 'critical'
      : level === 'warn' ? 'notice' : 'info';
  event.process = 'apache';
  if (m[3]) event.extra.pid = Number(m[3]);
  if (m[4]) event.ip = m[4];
  event.rule = { id: null, name: levelText, groups: ['apache'], level: null, scale: null };
  event.message = m[5];
  event.raw = line;
  return event;
}

/**
 * One Zeek TSV row, using the field names from the preceding #fields header.
 * @param {string[]} fields
 * @param {string[]} row
 * @param {string} raw
 * @returns {LogEvent}
 */
function parseZeekRow(fields, row, raw) {
  const data = {};
  fields.forEach((name, index) => {
    if (name) data[name] = row[index];
  });
  const event = emptyEvent();
  event.source = 'zeek';
  const ts = Number(data.ts);
  if (Number.isFinite(ts)) {
    const date = new Date(ts * 1000);
    if (!Number.isNaN(date.getTime())) event.time = date.toISOString();
  }
  const orig = data['id.orig_h'];
  if (orig && orig !== '-') event.ip = orig;
  const resp = data['id.resp_h'];
  if (resp && resp !== '-') event.extra.dst = resp;
  if (data.proto && data.proto !== '-') event.extra.proto = data.proto;
  event.message = [data.proto, data.service, data.conn_state]
    .filter((value) => value && value !== '-')
    .join(' ') || data.query || 'zeek';
  event.rule = { id: null, name: null, groups: ['zeek'], level: null, scale: null };
  event.raw = raw;
  return event;
}

const ENVOY_ACCESS_RE = /^\[([^\]]+)\] "([^"]*)" (\d{3}) (\S+) (\d+) (\d+) (\d+) (\d+|-)? "([^"]*)" "([^"]*)"(?: "([^"]*)" "([^"]*)" "([^"]*)")?/;

/**
 * Envoy access log (default text format):
 * "[time] \"GET / HTTP/1.1\" 200 - 0 123 45 2 \"10.0.0.5\" \"curl\" ..."
 * @param {string} line
 * @returns {LogEvent|null}
 */
function parseEnvoyAccessLine(line) {
  const m = ENVOY_ACCESS_RE.exec(String(line ?? ''));
  if (!m) return null;
  const event = emptyEvent();
  event.source = 'envoy';
  const parsed = new Date(m[1]);
  event.time = Number.isNaN(parsed.getTime()) ? null : parsed.toISOString();
  const status = Number(m[3]);
  event.severity = status >= 500 ? 'warning' : status >= 400 ? 'notice' : 'info';
  event.message = `${m[2]} - ${status}`;
  const client = m[9];
  if (client && /^[0-9a-f:.]+$/i.test(client)) event.ip = client;
  if (m[10]) event.extra.userAgent = m[10];
  if (m[12]) event.extra.authority = m[12];
  if (m[13]) event.extra.dst = m[13];
  if (m[4] && m[4] !== '-') event.extra.flags = m[4];
  event.rule = { id: null, name: null, groups: ['envoy'], level: null, scale: null };
  event.raw = line;
  return event;
}

const ZABBIX_RE = /^\s*(\d+):(\d{8}):(\d{6})\.(\d{3}) (.*)$/;

/**
 * Zabbix server/proxy/agent log: "  1234:20261206:100000.123 message".
 * The timestamp is in the daemon's local time.
 * @param {string} line
 * @returns {LogEvent|null}
 */
function parseZabbixLine(line) {
  const m = ZABBIX_RE.exec(String(line ?? ''));
  if (!m) return null;
  const event = emptyEvent();
  event.source = 'zabbix';
  const [, pid, day, clock, millis, message] = m;
  const date = new Date(
    Number(day.slice(0, 4)), Number(day.slice(4, 6)) - 1, Number(day.slice(6, 8)),
    Number(clock.slice(0, 2)), Number(clock.slice(2, 4)), Number(clock.slice(4, 6)), Number(millis),
  );
  event.time = Number.isNaN(date.getTime()) ? null : date.toISOString();
  event.extra.pid = Number(pid);
  // There is no level in the line - failures read as warnings.
  event.severity = /failed|error|cannot|unable|refused|timeout|not found/i.test(message) ? 'warning' : 'info';
  event.rule = { id: null, name: null, groups: ['zabbix'], level: null, scale: null };
  event.message = message;
  event.raw = line;
  return event;
}

function parsePlainLine(line) {
  const event = emptyEvent();
  event.message = line;
  event.raw = line;
  return event;
}

const JSON_SEVERITY_BY_NAME = {
  critical: 'critical', crit: 'critical', fatal: 'critical', emerg: 'critical', emergency: 'critical', alert: 'critical',
  error: 'warning', err: 'warning', warn: 'warning', warning: 'warning', major: 'warning',
  notice: 'notice',
  info: 'info', information: 'info', debug: 'info', trace: 'info', minor: 'info',
};

function firstDefined(obj, keys) {
  for (const key of keys) {
    const value = obj[key];
    if (value !== undefined && value !== null && value !== '') return value;
  }
  return null;
}

function firstString(obj, keys) {
  const value = firstDefined(obj, keys);
  if (value === null || typeof value === 'object') return null;
  return String(value);
}

function jsonTimestamp(value) {
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return null;
    const ms = value >= 1e11 ? value : value * 1000; // epoch ms vs epoch seconds
    const date = new Date(ms);
    return Number.isNaN(date.getTime()) ? null : date.toISOString();
  }
  if (typeof value === 'string') {
    const parsed = Date.parse(value);
    return Number.isNaN(parsed) ? value : new Date(parsed).toISOString();
  }
  return null;
}

function jsonSeverity(value) {
  if (typeof value === 'number') {
    return value >= 0 && value <= 7 ? severityFromSyslogLevel(value) : 'info';
  }
  if (typeof value === 'string') {
    const trimmed = value.trim().toLowerCase();
    if (/^\d+$/.test(trimmed)) {
      const numeric = Number(trimmed);
      return numeric >= 0 && numeric <= 7 ? severityFromSyslogLevel(numeric) : 'info';
    }
    return JSON_SEVERITY_BY_NAME[trimmed] || 'info';
  }
  return 'info';
}

/**
 * Case-insensitive view of an object's keys (journald uses UPPERCASE).
 * @param {JsonObject} obj
 * @returns {JsonObject}
 */
function lowerKeyView(obj) {
  const out = {};
  for (const key of Object.keys(obj)) {
    const lower = key.toLowerCase();
    if (!(lower in out)) out[lower] = obj[key];
  }
  return out;
}

/**
 * Best-effort mapping of an arbitrary JSON log object onto the common fields.
 * Unknown shapes still become an event whose message is the raw line.
 * @param {object} obj
 * @param {string} raw
 * @returns {LogEvent}
 */
/**
 * Suricata EVE JSON (alert/flow/dns/... events).
 * @param {JsonObject} obj
 * @param {string} raw
 * @returns {LogEvent}
 */
function parseSuricataEvent(obj, raw) {
  const event = emptyEvent();
  event.source = 'suricata';
  event.time = jsonTimestamp(typeof obj.timestamp === 'string' ? normalizeOffset(obj.timestamp) : null);
  event.ip = typeof obj.src_ip === 'string' ? obj.src_ip : null;
  if (obj.dest_ip) event.extra.dst = String(obj.dest_ip);
  if (obj.dest_port != null) event.extra.dport = String(obj.dest_port);
  if (obj.proto) event.extra.proto = String(obj.proto);
  const alert = obj.alert || {};
  const severity = Number(alert.severity);
  event.severity = severity === 1 ? 'critical' : severity === 2 ? 'warning' : severity === 3 ? 'notice' : 'info';
  event.message = alert.signature || `${obj.event_type} event`;
  event.rule = {
    id: alert.signature_id != null ? String(alert.signature_id) : null,
    name: alert.signature ?? null,
    groups: ['suricata'],
    level: Number.isFinite(severity) ? severity : null,
    scale: null,
  };
  if (alert.action) event.extra.action = String(alert.action);
  event.process = 'suricata';
  event.raw = raw;
  return event;
}

// Kubernetes API groups have the form <group>/<version>. Audit events use the
// exact audit.k8s.io group (e.g. v1, v1beta1); compare the whole value, never
// a domain substring - CodeQL flags hostname-prefix checks as incomplete URL
// sanitization.
const K8S_AUDIT_API_VERSION = /^audit\.k8s\.io\/v\d+(?:(?:alpha|beta)\d+)?$/;

/**
 * @param {unknown} apiVersion
 * @returns {boolean}
 */
function isK8sAuditApiVersion(apiVersion) {
  return typeof apiVersion === 'string' && K8S_AUDIT_API_VERSION.test(apiVersion);
}

/**
 * Kubernetes audit event JSON (audit.k8s.io).
 * @param {JsonObject} obj
 * @param {string} raw
 * @returns {LogEvent}
 */
function parseK8sAuditEvent(obj, raw) {
  const event = emptyEvent();
  event.source = 'k8s-audit';
  event.time = jsonTimestamp(firstDefined(obj, ['requestReceivedTimestamp', 'stageTimestamp']));
  event.ip = Array.isArray(obj.sourceIPs) && obj.sourceIPs.length ? String(obj.sourceIPs[0]) : null;
  event.user = obj.user && typeof obj.user.username === 'string' ? obj.user.username : null;
  const ref = obj.objectRef || {};
  const target = [ref.resource, ref.namespace, ref.name].filter(Boolean).join('/');
  const code = obj.responseStatus && obj.responseStatus.code;
  event.message = `${obj.verb ?? '?'} ${target}${code != null ? ` -> ${code}` : ''}`.trim();
  event.rule = { id: null, name: null, groups: ['k8s-audit'], level: null, scale: null };
  event.severity = code >= 400 ? 'warning' : 'info';
  event.process = 'kube-apiserver';
  event.raw = raw;
  return event;
}

/**
 * AWS CloudTrail event JSON.
 * @param {JsonObject} obj
 * @param {string} raw
 * @returns {LogEvent}
 */
function parseCloudTrailEvent(obj, raw) {
  const event = emptyEvent();
  event.source = 'cloudtrail';
  event.time = jsonTimestamp(obj.eventTime);
  event.ip = typeof obj.sourceIPAddress === 'string' ? obj.sourceIPAddress : null;
  const identity = obj.userIdentity || {};
  event.user = identity.userName || identity.arn
    || (identity.sessionContext && identity.sessionContext.sessionIssuer && identity.sessionContext.sessionIssuer.userName)
    || null;
  const error = obj.errorCode;
  event.message = `${obj.eventSource} ${obj.eventName}${error ? ` - ${error}` : ''}`;
  event.rule = { id: null, name: null, groups: ['cloudtrail'], level: null, scale: null };
  event.severity = error ? 'warning' : 'info';
  if (obj.awsRegion) event.extra.region = String(obj.awsRegion);
  if (error) event.extra.errorCode = String(error);
  event.process = 'cloudtrail';
  event.raw = raw;
  return event;
}

function parseGenericJsonEvent(obj, raw) {
  const fields = lowerKeyView(obj);
  const event = emptyEvent();
  event.source = 'json';
  const realtime = fields.__realtime_timestamp;
  if (realtime !== undefined && /^\d+$/.test(String(realtime))) {
    // journald: microseconds since the epoch
    const date = new Date(Number(realtime) / 1000);
    event.time = Number.isNaN(date.getTime()) ? null : date.toISOString();
  } else {
    event.time = jsonTimestamp(firstDefined(fields, ['timestamp', 'time', '@timestamp', 'ts', 'datetime', 'date']));
  }
  event.host = firstString(fields, ['host', 'hostname', '_hostname', 'server', 'node']);
  if (!event.host && fields.host && typeof fields.host === 'object' && typeof fields.host.name === 'string') {
    event.host = fields.host.name;
  }
  event.user = firstString(fields, ['user', 'username', 'account', 'login']);
  event.ip = firstString(fields, ['ip', 'remote_addr', 'client_ip', 'clientip', 'address']);
  event.process = firstString(fields, ['process', 'program', 'logger', 'app', 'service']);
  const level = firstDefined(fields, ['level', 'severity', 'loglevel', 'log_level', 'priority']);
  if (typeof level === 'number') event.rule.level = level;
  event.severity = jsonSeverity(level);
  const message = firstDefined(fields, ['message', 'msg', 'text', 'event', 'description', 'log']);
  if (message === null) event.message = raw;
  else event.message = typeof message === 'string' ? message.replace(/\n+$/, '') : JSON.stringify(message);
  if (fields.stream !== undefined) event.extra.stream = fields.stream;
  event.raw = raw;
  return event;
}

/**
 * @param {string} line
 * @returns {'wazuh'|'gelf'|'rsyslog'|'graylog-server'|'plaintext'|'json'|'access-log'|'firewall'|'cri'|'nginx'|'postgres'|'windows-eventlog'|'mysql'|'suricata'|'apache'|'k8s-audit'|'cloudtrail'|'zeek'|'envoy'|'zabbix'}
 */
function detectFormat(line) {
  const trimmed = line.trim();
  if (trimmed.startsWith('{')) {
    try {
      const obj = JSON.parse(trimmed);
      if (obj && typeof obj === 'object') {
        if (obj.rule && (obj.agent || obj.manager || obj.timestamp)) return 'wazuh';
        if (obj.version === '1.1' || (typeof obj.host === 'string' && ('short_message' in obj || 'message' in obj))) return 'gelf';
        if (obj.event_type && (obj.src_ip || obj.flow_id)) return 'suricata';
        if (obj.kind === 'Event' && isK8sAuditApiVersion(obj.apiVersion)) return 'k8s-audit';
        if (obj.eventSource && obj.eventName) return 'cloudtrail';
        return 'json';
      }
    } catch (e) { /* not JSON - fall through */ }
  }
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3} \w+\s+: /.test(line)) return 'graylog-server';
  if (/^[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2} \S+ /.test(line)) return 'rsyslog';
  if (ACCESS_LOG_RE.test(line)) return 'access-log';
  if (CRI_RE.test(line)) return 'cri';
  if (NGINX_ERROR_RE.test(line)) return 'nginx';
  if (POSTGRES_RE.test(line)) return 'postgres';
  if (MYSQL_RE.test(line)) return 'mysql';
  const apache = APACHE_ERROR_RE.exec(line);
  if (apache && APACHE_DATE_RE.test(apache[1])) return 'apache';
  if (ZABBIX_RE.test(line)) return 'zabbix';
  if (ENVOY_ACCESS_RE.test(line)) return 'envoy';
  if (/^<Event[\s>]/i.test(line.trim())) return 'windows-eventlog';
  return 'plaintext';
}

function tryParseJson(text) {
  try {
    const obj = JSON.parse(text);
    return obj && typeof obj === 'object' ? obj : null;
  } catch (e) {
    return null;
  }
}

function salvageJsonPrefix(text) {
  let inString = false;
  let escaped = false;
  let depth = 0;
  let started = false;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (inString) {
      if (escaped) escaped = false;
      else if (code === 92) escaped = true;
      else if (code === 34) inString = false;
      continue;
    }
    if (code === 34) { inString = true; started = true; continue; }
    if (code === 123 || code === 91) { depth++; started = true; }
    else if (code === 125 || code === 93) {
      depth--;
      if (started && depth === 0) {
        const raw = text.slice(0, i + 1);
        const value = tryParseJson(raw);
        if (value) return { value, raw, rest: text.slice(i + 1) };
      }
      if (depth < 0) return null;
    }
  }
  return null;
}

/**
 * @param {JsonObject} obj
 * @param {string} raw
 * @returns {LogEvent}
 */
function eventFromJson(obj, raw) {
  if (obj.rule && (obj.agent || obj.manager || obj.timestamp)) return parseWazuhEvent(obj, raw);
  if (obj.version === '1.1' || (typeof obj.host === 'string' && ('short_message' in obj || 'message' in obj))) return parseGelfEvent(obj, raw);
  if (obj.event_type && (obj.src_ip || obj.flow_id)) return parseSuricataEvent(obj, raw);
  if (obj.kind === 'Event' && isK8sAuditApiVersion(obj.apiVersion)) return parseK8sAuditEvent(obj, raw);
  if (obj.eventSource && obj.eventName) return parseCloudTrailEvent(obj, raw);
  return parseGenericJsonEvent(obj, raw);
}

function parseTextLine(line) {
  const first = line.charCodeAt(0);
  // Graylog server lines start with a year, RFC3164 syslog lines with a month name.
  // Checking the first character avoids running both regexes on plain text lines.
  if (first >= 48 && first <= 57) {
    return parseGraylogServerLine(line) || parseAccessLogLine(line) || parseApplianceKvLine(line)
      || parseCriLine(line) || parseNginxErrorLine(line) || parsePostgresLine(line)
      || parseMysqlLine(line) || parseZabbixLine(line) || parsePlainLine(line);
  }
  if (first >= 65 && first <= 90) {
    const syslog = parseRsyslogLine(line);
    if (syslog) {
      // Apache error lines often arrive through syslog: the message part
      // still carries the full Apache format.
      const apache = parseApacheErrorLine(syslog.message);
      if (apache) {
        if (!apache.host) apache.host = syslog.host;
        apache.raw = line;
        return apache;
      }
      return syslog;
    }
    return parseAccessLogLine(line) || parseApplianceKvLine(line) || parsePlainLine(line);
  }
  return parseAccessLogLine(line) || parseApacheErrorLine(line) || parseApplianceKvLine(line)
    || parseEnvoyAccessLine(line) || parseZabbixLine(line) || parsePlainLine(line);
}

// Pretty-printed JSON alerts can easily exceed a few thousand lines. Keep a
// generous cap so a single large document is not split into plaintext noise,
// while still bounding how much garbage input one accumulation can consume.
const MAX_JSON_ACCUMULATION = 100000;
const MAX_XML_EVENT_LINES = 200;

/**
 * Net count of `{`, `[`, `}`, `]` outside JSON strings.
 * @param {string} text
 * @returns {number}
 */
function jsonBalanceDelta(text) {
  let delta = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (inString) {
      if (escaped) escaped = false;
      else if (code === 92) escaped = true; // backslash
      else if (code === 34) inString = false; // quote
      continue;
    }
    if (code === 34) inString = true;
    else if (code === 123 || code === 91) delta++; // { [
    else if (code === 125 || code === 93) delta--; // } ]
  }
  return delta;
}

/**
 * True for indented continuation lines and stack trace trailers ("Caused by:", "... N more").
 * @param {string} line
 * @returns {boolean}
 */
function isContinuationLine(line) {
  const first = line.charCodeAt(0);
  if (first === 32 || first === 9) return true;
  if (first === 67) return line.startsWith('Caused by:');
  if (first === 46) return /^\.\.\. \d+ more/.test(line);
  if (first > 32 && first !== 160) return false;
  return /^\s/.test(line);
}

function pushJsonValue(events, unparsed, value, raw) {
  if (Array.isArray(value)) {
    for (const item of value) {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        events.push(eventFromJson(item, JSON.stringify(item)));
      } else {
        unparsed.push(JSON.stringify(item));
      }
    }
    return;
  }
  if (value && typeof value === 'object') {
    events.push(eventFromJson(value, raw));
    return;
  }
  unparsed.push(raw);
}

const PARSE_CHUNK_LINES = 5000;
const ZEEK_DIRECTIVE_RE = /^#(?:separator|set_separator|empty_field|unset_field|path|fields|types|open|close)\b/;

/**
 * Parse a block of log text into normalized events, yielding every chunk so a
 * huge input can be processed without freezing the page.
 * Multi-line pretty-printed JSON is joined into one event; broken lines are
 * collected in `unparsed` instead of failing the whole input.
 * @param {string} text
 * @returns {Generator<void, {events: LogEvent[], unparsed: string[]}, void>}
 */
function* parseLogTextGen(text) {
  const events = [];
  const unparsed = [];
  const lines = String(text ?? '').split(/\r\n|\r|\n/);
  /** @type {string[]|null} */
  let zeekFields = null;

  for (let i = 0; i < lines.length; i++) {
    if (i % PARSE_CHUNK_LINES === 0) yield;
    const line = lines[i];
    if (!line) continue;
    const trimmed = line.trim();
    if (!trimmed) continue;

    // Zabbix daemon lines start with indentation + pid:date:time - each is a
    // complete record, so they must not be joined as continuation lines.
    const zabbixLine = parseZabbixLine(line);
    if (zabbixLine) {
      events.push(zabbixLine);
      continue;
    }

    // Zeek: the #fields header names the TSV columns of the following rows.
    // Only real Zeek directives are skipped - ordinary "# comment" lines from
    // other logs keep their normal handling, and a line that is neither a
    // directive nor a matching TSV row ends the Zeek block.
    if (trimmed.startsWith('#')) {
      if (ZEEK_DIRECTIVE_RE.test(trimmed)) {
        if (/^#fields\b/.test(trimmed)) zeekFields = trimmed.split(/\s+/).slice(1);
        else if (/^#close\b/.test(trimmed)) zeekFields = null;
        continue;
      }
    } else if (zeekFields) {
      if (line.includes('\t')) {
        const row = line.split('\t');
        if (row.length === zeekFields.length && /^\d+(?:\.\d+)?$/.test(row[0])) {
          events.push(parseZeekRow(zeekFields, row, line));
          continue;
        }
      }
      zeekFields = null;
    }

    const firstCode = trimmed.charCodeAt(0);
    if (firstCode === 60 && /^<Event[\s>]/i.test(trimmed)) {
      // A Windows event may span dozens of lines - join until </Event>.
      let xml = line;
      let consumed = i;
      const limit = Math.min(lines.length, i + MAX_XML_EVENT_LINES);
      while (!/<\/Event>/i.test(xml) && consumed + 1 < limit) {
        consumed++;
        xml += '\n' + lines[consumed];
      }
      const event = parseWindowsEventXml(xml);
      if (event) events.push(event);
      else unparsed.push(xml);
      i = consumed;
      continue;
    }
    if (firstCode !== 123 && firstCode !== 91) {
      if (isContinuationLine(line) && events.length) {
        const prev = events[events.length - 1];
        prev.message += '\n' + line.trimEnd();
        prev.raw += '\n' + line;
        continue;
      }
      events.push(parseTextLine(line));
      continue;
    }

    const single = tryParseJson(trimmed);
    if (single) {
      pushJsonValue(events, unparsed, single, line);
      continue;
    }

    // Accumulate a multi-line JSON document. Only attempt JSON.parse when the
    // brackets balance - that keeps garbage input linear instead of quadratic.
    let joined = line;
    let balance = jsonBalanceDelta(line);
    let resolved = false;
    let consumed = i;
    const limit = Math.min(lines.length, i + MAX_JSON_ACCUMULATION);

    // A single line may contain a valid JSON value followed by trailing junk.
    // Salvage the JSON prefix so following log lines are not swallowed.
    if (balance <= 0) {
      const salvaged = salvageJsonPrefix(line);
      if (salvaged) {
        pushJsonValue(events, unparsed, salvaged.value, salvaged.raw);
        if (salvaged.rest.trim()) unparsed.push(salvaged.rest);
        continue;
      }
      // Lines like `[INFO] boot` balance to zero but are not JSON. Treat them
      // as normal log lines instead of joining them with everything that follows.
      events.push(parseTextLine(line));
      continue;
    }

    for (let j = i + 1; j < limit; j++) {
      const next = lines[j];
      // A fresh record starts at column 0 and parses on its own.
      if (/^[{\[]/.test(next) && tryParseJson(next)) break;
      joined += '\n' + next;
      consumed = j;
      balance += jsonBalanceDelta(next);
      if (balance <= 0) {
        const parsed = tryParseJson(joined);
        if (parsed) {
          pushJsonValue(events, unparsed, parsed, joined);
        } else {
          const salvaged = salvageJsonPrefix(joined);
          if (salvaged) {
            pushJsonValue(events, unparsed, salvaged.value, salvaged.raw);
            if (salvaged.rest.trim()) unparsed.push(salvaged.rest);
          } else {
            unparsed.push(joined);
          }
        }
        resolved = true;
        break;
      }
    }
    if (!resolved) unparsed.push(joined);
    i = consumed;
  }

  return { events, unparsed };
}

/**
 * Synchronous parse (tests, small inputs).
 * @param {string} text
 * @returns {{events: LogEvent[], unparsed: string[]}}
 */
function parseLogText(text) {
  const iterator = parseLogTextGen(text);
  let step = iterator.next();
  while (!step.done) step = iterator.next();
  return step.value;
}

/**
 * Async parse for big inputs: gives the event loop a turn between chunks.
 * @param {string} text
 * @returns {Promise<{events: LogEvent[], unparsed: string[]}>}
 */
async function parseLogTextChunked(text) {
  const iterator = parseLogTextGen(text);
  let step = iterator.next();
  while (!step.done) {
    await new Promise((resolve) => setTimeout(resolve, 0));
    step = iterator.next();
  }
  return step.value;
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    parseWazuhEvent,
    severityFromWazuhLevel,
    severityFromSyslogLevel,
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
    parseSuricataEvent,
    parseK8sAuditEvent,
    parseCloudTrailEvent,
    parseEnvoyAccessLine,
    parseZabbixLine,
    parsePlainLine,
    detectFormat,
    parseLogText,
    parseLogTextChunked,
  };
}
