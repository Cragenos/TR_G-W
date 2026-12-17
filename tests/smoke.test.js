const { test, assertEqual } = require('./assert.js');

test('harness: passing assertion is registered', () => {
  assertEqual(1 + 1, 2);
});
