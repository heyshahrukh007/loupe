const db = require('../db/orders');

function create() {
  return db.insert();
}

module.exports = { create };
