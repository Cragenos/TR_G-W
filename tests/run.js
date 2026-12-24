const { runTests } = require('./assert.js');
require('./smoke.test.js');
require('./privacy.test.js');
require('./integrity.test.js');
require('./code-guard.test.js');
require('./workflows.test.js');
require('./a11y.test.js');
require('./i18n.test.js');
require('./parser.test.js');
require('./hidden.test.js');
require('./soceng.test.js');
require('./samples.test.js');
require('./fuzz.test.js');
require('./explain.test.js');
require('./app.test.js');
require('./ai.test.js');
require('./mask.test.js');
require('./wasm.test.js');

runTests().then(({ failed }) => {
  process.exitCode = failed > 0 ? 1 : 0;
});
