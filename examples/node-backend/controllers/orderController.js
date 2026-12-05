const fs = require('fs');
const db = require('../config/db-safe');

// Unbounded ORM query without pagination (OPS-OOM-001)
exports.listAllOrders = async (req, res) => {
  const orders = await prisma.order.findMany();
  res.json(orders);
};

// Unbounded client-controlled pagination limit (OPS-OOM-003)
exports.searchOrders = async (req, res) => {
  const limit = Number(req.query.limit) || 20;
  const orders = await prisma.order.findMany({ take: limit });
  res.json(orders);
};

// N+1 DB query inside loop (OPS-PERF-001)
exports.enrichOrders = async (items) => {
  const enriched = [];
  for (const item of items) {
    const customer = await db.query('SELECT name FROM customers WHERE id = ?', [item.customerId]);
    enriched.push({ ...item, customer });
  }
  return enriched;
};

// Blocking sync I/O inside async route handler (OPS-PERF-002)
exports.downloadReport = async (req, res) => {
  const data = fs.readFileSync('./exports/report.csv');
  res.send(data);
};
