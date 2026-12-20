const { test, assertEqual, assertDeepEqual, assertTrue } = require('./assert.js');
const { wasmApi } = require('../wasm-loader.js');

test('wasm: loader always exposes a working API', () => {
  assertEqual(typeof wasmApi.available, 'boolean');
  assertEqual(typeof wasmApi.maskIpv4('from 10.0.0.5'), 'string');
});

test('wasm: masks IPv4 when the artifact is built', () => {
  // Skips until `cargo build` + embed-wasm run - see wasm-core/README.md.
  if (!wasmApi.available) return;
  assertEqual(wasmApi.maskIpv4('from 10.0.0.5'), 'from [IP-1]');
  assertEqual(wasmApi.maskIpv4('a 10.0.0.5 b 10.0.0.6 c 10.0.0.5'), 'a [IP-1] b [IP-2] c [IP-1]');
});

test('wasm: regex matching is linear and reports unsupported patterns', () => {
  if (!wasmApi.available) return;
  assertEqual(wasmApi.regexTest('failed', 'i', 'Failed password'), true);
  assertEqual(wasmApi.regexTest('failed', '', 'Failed password'), false);
  // Catastrophic for a backtracking engine - must finish quickly here.
  const started = Date.now();
  const result = wasmApi.regexTest('(a+)+$', '', 'a'.repeat(5000) + 'b');
  assertEqual(result, false);
  assertTrue(Date.now() - started < 2000);
  // Lookarounds are not supported by the Rust crate - the caller falls back.
  assertEqual(wasmApi.regexTest('(?<=a)b', '', 'ab'), null);
});

test('wasm: regex spans come back as offsets', () => {
  if (!wasmApi.available) return;
  assertDeepEqual(wasmApi.regexSpans('\\d+', '', 'a12 b345'), [
    { start: 1, end: 3 },
    { start: 5, end: 8 },
  ]);
  // UTF-8 byte offsets from Rust must be converted to JS string indices.
  assertDeepEqual(wasmApi.regexSpans('\\d+', '', 'żółć 12'), [{ start: 5, end: 7 }]);
});
