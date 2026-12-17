const queue = require('../queue');
function start() {
  queue.subscribe('NoiseTopic6', () => {});
}
module.exports = { start };
