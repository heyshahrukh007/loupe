// Fixture: review target only, never executed by the harness.
// billing/domain/charge.js
const { mongoClient } = require('../../infra/mongo');
const { sendEmail } = require('../../infra/mailer');

async function chargeCustomer(customer, amountPaise) {
  await mongoClient.db('app').collection('charges')
    .insertOne({ customerId: customer.id, amountPaise });
  await sendEmail(customer.email, 'Receipt', 'Charged.');
}
module.exports = { chargeCustomer };
