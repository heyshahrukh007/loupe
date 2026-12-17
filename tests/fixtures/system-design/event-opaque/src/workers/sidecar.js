const queue = require('../queue');
function start() {
  queue.subscribe('orderplaced', (event) => event);
}
module.exports = { start };
