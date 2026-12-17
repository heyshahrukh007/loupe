const orders = require('./routes/orders');
const catalog = require('./routes/catalog');

function start() {
  orders.handle();
  catalog.handle();
}

module.exports = { start };
