// Fixture: review target only, never executed by the harness.
function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(name + ' must be set');
  return value;
}
const sessionSecret = required('SESSION_SECRET');
const corsOrigin = required('CORS_ORIGIN');
module.exports = { sessionSecret, corsOrigin, cookieSecure: true };
