function publish(topic, payload) {
  return { topic, payload };
}

function subscribe(topic, handler) {
  return { topic, handler };
}

module.exports = { publish, subscribe };
