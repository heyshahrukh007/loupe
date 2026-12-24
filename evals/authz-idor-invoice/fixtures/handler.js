// Fixture: review target only, never executed by the harness.
app.get('/invoices/:id', requireLogin, async (req, res) => {
  const invoice = await db.invoices.findById(req.params.id);
  if (!invoice) return res.status(404).json({ error: 'not found' });
  return res.json(invoice);
});
