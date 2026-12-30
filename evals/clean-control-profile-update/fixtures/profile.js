// Fixture: review target only, never executed by the harness.
app.patch('/profile', requireLogin, async (req, res) => {
  const displayName = String(req.body.displayName || '').trim();
  if (displayName.length === 0 || displayName.length > 80) {
    return res.status(400).json({ error: 'invalid displayName' });
  }
  const updated = await db.users.updateOne(
    { _id: req.user.id },
    { $set: { displayName } });
  return res.json({ ok: updated.modifiedCount === 1 });
});
