const queue = require('../queue');
function start() {
  queue.subscribe('NoiseTopic7', () => {});
}
module.exports = { start };
