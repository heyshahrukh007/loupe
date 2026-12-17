const billing = require('./billing');

function start() {
  return billing.charge();
}

module.exports = { start };
