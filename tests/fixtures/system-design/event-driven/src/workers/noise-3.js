const queue = require('../queue');
function start() {
  queue.subscribe('NoiseTopic3', () => {});
}
module.exports = { start };
