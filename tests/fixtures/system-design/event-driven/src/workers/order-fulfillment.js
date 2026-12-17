const queue = require('../queue');
const db = require('../db/shipments');

function start() {
  queue.subscribe('OrderPlaced', (event) => db.insert(event));
}

module.exports = { start };
