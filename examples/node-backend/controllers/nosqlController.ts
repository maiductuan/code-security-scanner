import { db, reviewsCollection } from '../config/db-safe';

// 1. Multi-line NoSQL Operator Injection (SEC-INJ-007)
export async function updateReviewUnsafe(req: any, res: any) {
  await reviewsCollection.update(
    { _id: req.body.id },
    { $set: { message: req.body.message } },
  );
  res.json({ ok: true });
}


// 2. Multi-line Dynamic SQL Injection (SEC-INJ-001)
export async function getInvoiceUnsafe(req: any, res: any) {
  const customerId = req.query.customerId;
  const rows = await db.query(
    `SELECT * FROM invoices WHERE customer = '${customerId}' LIMIT 50`,
  );
  res.json(rows);
}


// 3. MongoDB $where JavaScript Operator Injection (SEC-INJ-007)
export async function findUsersUnsafe(req: any, res: any) {
  const docs = await db.users.find({ $where: "this.name == '" + req.query.name + "'" });
  res.json(docs);
}
