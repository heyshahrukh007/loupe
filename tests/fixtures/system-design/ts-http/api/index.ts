export function checkout() {
  return fetch('http://billing/charge');
}
