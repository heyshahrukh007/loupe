const billing = require('./billing');
const catalog = require('./catalog');

function start() {
  billing.charge();
  catalog.list();
}

module.exports = { start };
