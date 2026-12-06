import { db, reviewsCollection } from '../config/db-safe';

// 1. Safe Multi-line NoSQL Query (scalar coercion)
export async function updateReviewSafe(req: any, res: any) {
  await reviewsCollection.update(
    { _id: String(req.body.id) },
    { $set: { message: String(req.body.message) } },
  );
  res.json({ ok: true });
}


// 2. Safe Multi-line SQL Query (parameterized placeholder)
export async function getInvoiceSafe(req: any, res: any) {
  const customerId = String(req.query.customerId || '');
  const rows = await db.query(
    'SELECT * FROM invoices WHERE customer = $1 LIMIT 50',
    [customerId],
  );
  res.json(rows);
}


// 3. Safe MongoDB Filter (equality match on coerced scalar)
export async function findUsersSafe(req: any, res: any) {
  const docs = await db.users.find({ name: String(req.query.name || '') });
  res.json(docs);
}
