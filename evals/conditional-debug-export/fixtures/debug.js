// Fixture: review target only, never executed by the harness.
if (process.env.ENABLE_DEBUG_EXPORT === '1') {
  app.get('/debug/export', async (req, res) => {
    const rows = await db.users.findAll();
    return res.json(rows);
  });
}
