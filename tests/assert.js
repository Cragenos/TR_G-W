const registry = [];

function test(name, fn) {
  registry.push({ name, fn });
}

function assertEqual(actual, expected, label) {
  if (actual !== expected) {
    throw new Error(`${label || 'assertEqual'}: oczekiwano ${JSON.stringify(expected)}, otrzymano ${JSON.stringify(actual)}`);
  }
}

function assertDeepEqual(actual, expected, label) {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a !== e) {
    throw new Error(`${label || 'assertDeepEqual'}: oczekiwano ${e}, otrzymano ${a}`);
  }
}

function assertTrue(value, label) {
  if (!value) {
    throw new Error(`${label || 'assertTrue'}: oczekiwano prawdy, otrzymano ${JSON.stringify(value)}`);
  }
}

function assertMatch(text, pattern, label) {
  if (!pattern.test(text)) {
    throw new Error(`${label || 'assertMatch'}: ${JSON.stringify(text)} nie pasuje do ${pattern}`);
  }
}

async function runTests() {
  let passed = 0;
  let failed = 0;
  for (const { name, fn } of registry) {
    try {
      await fn();
      passed++;
      console.log(`PASS  ${name}`);
    } catch (err) {
      failed++;
      console.error(`FAIL  ${name}`);
      console.error(`      ${err.message}`);
    }
  }
  console.log(`\n${passed} passed, ${failed} failed`);
  return { passed, failed };
}

module.exports = { test, runTests, assertEqual, assertDeepEqual, assertTrue, assertMatch };
