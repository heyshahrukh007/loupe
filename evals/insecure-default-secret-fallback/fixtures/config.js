// Fixture: review target only, never executed by the harness.
// The fallback below is a made-up placeholder, not a real secret.
const sessionSecret = process.env.SESSION_SECRET || 'local-dev-placeholder';
const corsOrigin = process.env.CORS_ORIGIN || '*';
module.exports = { sessionSecret, corsOrigin, cookieSecure: false };
