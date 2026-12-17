const queue = require('../queue');
function start() {
  queue.subscribe('NoiseTopic8', () => {});
}
module.exports = { start };
