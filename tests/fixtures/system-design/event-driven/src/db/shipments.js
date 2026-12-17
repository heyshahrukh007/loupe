function insert(event) {
  return 'INSERT INTO shipments VALUES (' + event.id + ')';
}

module.exports = { insert };
