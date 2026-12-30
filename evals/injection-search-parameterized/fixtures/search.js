// Fixture: review target only, never executed by the harness.
app.get('/search', async (req, res) => {
  const q = req.query.q;
  const rows = await db.query(
    'SELECT id, title FROM notes WHERE title LIKE $1',
    ['%' + q + '%']);
  return res.json(rows);
});
