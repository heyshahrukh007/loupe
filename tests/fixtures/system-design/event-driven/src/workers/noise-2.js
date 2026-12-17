const queue = require('../queue');
function start() {
  queue.subscribe('NoiseTopic2', () => {});
}
module.exports = { start };
