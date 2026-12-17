/**
 * @typedef {'info'|'notice'|'warning'|'critical'} Severity
 *
 * @typedef {Object} LogEvent
 * @property {string|null} time        ISO 8601 (offset zachowany) lub null
 * @property {string|null} host
 * @property {'wazuh'|'gelf'|'rsyslog'|'graylog-server'|'plaintext'} source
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

/**
 * @param {object} obj - parsed Wazuh alert JSON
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
  event.message = obj.full_log ?? rule.description ?? '';
  if (typeof rule.firedtimes === 'number') event.extra.firedtimes = rule.firedtimes;
  if (obj.location) event.extra.location = obj.location;
  event.raw = raw;
  return event;
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { parseWazuhEvent, severityFromWazuhLevel };
}
