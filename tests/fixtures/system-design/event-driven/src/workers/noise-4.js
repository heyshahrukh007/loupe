const queue = require('../queue');
function start() {
  queue.subscribe('NoiseTopic4', () => {});
}
module.exports = { start };
