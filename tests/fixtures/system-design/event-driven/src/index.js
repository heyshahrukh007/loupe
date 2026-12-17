const orders = require('./api/orders');
const fulfillment = require('./workers/fulfillment');

module.exports = { orders, fulfillment };
