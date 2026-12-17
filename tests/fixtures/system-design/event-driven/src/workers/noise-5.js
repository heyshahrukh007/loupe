const queue = require('../queue');
function start() {
  queue.subscribe('NoiseTopic5', () => {});
}
module.exports = { start };
