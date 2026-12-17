function insert(order) {
  return 'INSERT INTO orders VALUES (' + order.id + ')';
}

module.exports = { insert };
