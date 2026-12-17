const queue = require('../queue');

function start() {
  queue.subscribe('InvoiceCreated', () => {});
}

module.exports = { start };
