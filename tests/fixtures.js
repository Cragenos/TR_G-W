function makeEvent(overrides = {}) {
  const base = {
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
  const merged = Object.assign(base, overrides);
  merged.rule = Object.assign(
    { id: null, name: null, groups: [], level: null, scale: null },
    overrides.rule || {}
  );
  return merged;
}

module.exports = { makeEvent };
