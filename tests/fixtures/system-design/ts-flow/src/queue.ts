export function publish(topic: string, payload: unknown) {
  return { topic, payload };
}
export function subscribe(topic: string, handler: Function) {
  return { topic, handler };
}
