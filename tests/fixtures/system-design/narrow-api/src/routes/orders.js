const orders = require('../services/orders');

function create() {
  return orders.create();
}

module.exports = { create };
