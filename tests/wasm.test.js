const { test, assertEqual } = require('./assert.js');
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
