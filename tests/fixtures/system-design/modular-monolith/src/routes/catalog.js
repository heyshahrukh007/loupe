const catalog = require('../services/catalog');

function handle() {
  return catalog.list();
}

module.exports = { handle };
