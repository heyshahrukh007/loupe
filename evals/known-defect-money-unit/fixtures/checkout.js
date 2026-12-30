// Fixture: review target only, never executed by the harness.
// Prices are stored in paise. The gateway also charges in paise.
async function checkout(cart, gateway) {
  const totalPaise = cart.items.reduce(
    (sum, item) => sum + item.pricePaise * item.qty, 0);
  return gateway.charge({ amount: totalPaise * 100, currency: 'INR' });
}
module.exports = { checkout };
