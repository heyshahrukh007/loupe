const orders = require('./api/orders');
const fulfillment = require('./workers/order-fulfillment');

module.exports = { orders, fulfillment };
