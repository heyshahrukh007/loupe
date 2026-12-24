// Fixture: review target only, never executed by the harness.
// billing/domain/charge.js — ports are injected by the composition root.
function makeChargeCustomer({ chargeStore, notifier }) {
  return async function chargeCustomer(customer, amountPaise) {
    await chargeStore.record({ customerId: customer.id, amountPaise });
    await notifier.receipt(customer.email);
  };
}
module.exports = { makeChargeCustomer };
