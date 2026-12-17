const orders = require('../services/orders');

function handle() {
  return orders.create({ id: '1' });
}

module.exports = { handle };
