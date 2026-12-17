const db = require('../db/orders');

function create(order) {
  return db.insert(order);
}

module.exports = { create };
