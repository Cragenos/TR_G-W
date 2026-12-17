const { runTests } = require('./assert.js');
require('./smoke.test.js');
require('./parser.test.js');

runTests().then(({ failed }) => {
  process.exitCode = failed > 0 ? 1 : 0;
});
