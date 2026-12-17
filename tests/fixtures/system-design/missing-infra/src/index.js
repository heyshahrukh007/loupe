const notes = require('./routes/notes');

function start() {
  return notes.list();
}

module.exports = { start };
