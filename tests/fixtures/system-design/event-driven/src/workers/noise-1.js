const queue = require('../queue');
function start() {
  queue.subscribe('NoiseTopic1', () => {});
}
module.exports = { start };
