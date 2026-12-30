// Fixture: review target only, never executed by the harness.
app.get('/invoices/:id', requireLogin, async (req, res) => {
  const invoice = await db.invoices.findOne({
    _id: req.params.id,
    ownerId: req.user.id,
  });
  if (!invoice) return res.status(404).json({ error: 'not found' });
  return res.json(invoice);
});
