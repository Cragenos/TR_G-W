const fs = require('fs');
const path = require('path');
const { test, assertEqual, assertDeepEqual, assertTrue } = require('./assert.js');

const ROOT = path.join(__dirname, '..');
const WORKFLOW_DIR = path.join(ROOT, '.github', 'workflows');
const PINNED_ACTION = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+@[0-9a-f]{40}$/;
// Scorecard's Pinned-Dependencies check treats `npm install/update` as
// unpinned; `npm ci` verifies every package against package-lock.json.
const UNPINNED_NPM = /\bnpm\s+(?:install|i|install-test|update)\b/;

function workflows() {
  return fs.readdirSync(WORKFLOW_DIR)
    .filter((name) => /\.ya?ml$/.test(name))
    .map((name) => ({
      file: name,
      text: fs.readFileSync(path.join(WORKFLOW_DIR, name), 'utf8'),
    }));
}

function actionRefs(text) {
  return [...text.matchAll(/^\s*(?:-\s*)?uses:\s*['"]?([^\s'"]+)['"]?/gm)].map((m) => m[1]);
}

function unpinnedActions(text) {
  return actionRefs(text).filter((ref) => {
    if (ref.startsWith('./')) return false;
    if (ref.startsWith('docker://') && /@sha256:[0-9a-f]{64}$/.test(ref)) return false;
    return !PINNED_ACTION.test(ref);
  });
}

function unpinnedNpmCommands(text) {
  return text.split(/\r?\n/)
    .filter((line) => !/^\s*#/.test(line))
    .filter((line) => UNPINNED_NPM.test(line));
}

test('workflows pin every external action by full commit SHA', () => {
  let count = 0;
  for (const { file, text } of workflows()) {
    assertDeepEqual(unpinnedActions(text), [], file);
    count += actionRefs(text).length;
  }
  assertTrue(count > 0, 'expected at least one action reference');
  // Teeth: an unpinned tag is caught, a 40-char SHA and local action pass.
  assertDeepEqual(unpinnedActions('      - uses: actions/checkout@v7\n'), ['actions/checkout@v7']);
  assertDeepEqual(unpinnedActions(`      - uses: actions/checkout@${'a'.repeat(40)}\n`), []);
  assertDeepEqual(unpinnedActions('      - uses: ./local-action\n'), []);
});

test('workflows install npm dependencies through the lockfile', () => {
  const all = workflows();
  for (const { file, text } of all) {
    assertDeepEqual(unpinnedNpmCommands(text), [], file);
  }
  assertTrue(all.some(({ text }) => /\bnpm\s+ci\b/.test(text)), 'expected npm ci in a workflow');
  // Teeth: the previous npm install command is caught.
  assertEqual(unpinnedNpmCommands('        run: npm install --no-save fast-check@5.0.1').length, 1);
  assertDeepEqual(unpinnedNpmCommands('        run: npm ci'), []);
});

test('dev dependencies have exact versions and a complete lockfile', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const lock = JSON.parse(fs.readFileSync(path.join(ROOT, 'package-lock.json'), 'utf8'));
  const dev = pkg.devDependencies || {};
  const names = Object.keys(dev).sort();
  assertTrue(names.includes('fast-check'), 'missing fast-check devDependency');
  assertTrue(names.includes('typescript'), 'missing typescript devDependency');
  for (const name of names) {
    assertTrue(/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(dev[name]), `${name} is not pinned: ${dev[name]}`);
    const entry = lock.packages && lock.packages[`node_modules/${name}`];
    assertTrue(entry !== undefined, `package-lock is missing ${name}`);
    assertEqual(entry.version, dev[name], `${name} lock version`);
    assertTrue(/^https:\/\/registry\.npmjs\.org\//.test(entry.resolved || ''), `${name} resolved URL`);
    assertTrue(/^sha512-/.test(entry.integrity || ''), `${name} integrity hash`);
  }
  const rootLock = lock.packages && lock.packages[''];
  assertTrue(rootLock !== undefined, 'package-lock lacks the root entry');
  assertDeepEqual(
    Object.keys(rootLock.devDependencies || {}).sort().map((k) => [k, rootLock.devDependencies[k]]),
    names.map((k) => [k, dev[k]]),
  );
  for (const [key, entry] of Object.entries(lock.packages || {})) {
    if (!key) continue;
    assertTrue(entry.resolved && entry.integrity, `lock entry lacks integrity: ${key}`);
  }
});

test('dependabot keeps npm dev dependencies updated', () => {
  const text = fs.readFileSync(path.join(ROOT, '.github', 'dependabot.yml'), 'utf8');
  assertTrue(/package-ecosystem:\s*["']npm["']/.test(text));
});
