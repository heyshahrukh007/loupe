const queue = require('../queue');

function place(order) {
  queue.publish('OrderPlaced', order);
}

module.exports = { place };
