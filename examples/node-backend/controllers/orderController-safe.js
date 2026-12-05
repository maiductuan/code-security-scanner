const fs = require('fs');
const db = require('../config/db-safe');

// Safe: Paginated ORM query with bounded limit
exports.listAllOrders = async (req, res) => {
  const page = Math.max(1, Number(req.query.page) || 1);
  const limit = Math.min(Math.max(1, Number(req.query.limit) || 20), 100);
  const orders = await prisma.order.findMany({
    take: limit,
    skip: (page - 1) * limit,
  });
  res.json(orders);
};

// Safe: Clamped client limit passed to query
exports.searchOrders = async (req, res) => {
  const limit = Math.min(Math.max(1, Number(req.query.limit) || 20), 100);
  const orders = await prisma.order.findMany({ take: limit });
  res.json(orders);
};

// Safe: Single batched query outside loop
exports.enrichOrders = async (items) => {
  const ids = items.map((item) => item.customerId);
  const customers = await db.query('SELECT id, name FROM customers WHERE id IN (?) LIMIT 100', [ids]);
  return items.map((item) => ({ ...item, customers }));
};

// Safe: Non-blocking stream in route handler
exports.downloadReport = async (req, res) => {
  fs.createReadStream('./exports/report.csv').pipe(res);
};
