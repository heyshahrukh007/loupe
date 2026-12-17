const http = require('http');

function checkout() {
  return fetch('http://billing/charge');
}

module.exports = { checkout, http };
