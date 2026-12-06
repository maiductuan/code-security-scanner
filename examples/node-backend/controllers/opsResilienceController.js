const axios = require('axios');
const { Pool } = require('pg');
const { PrismaClient } = require('@prisma/client');

// 1. Unbounded Promise.all I/O fan-out (OPS-PERF-003)
exports.processBatchUnsafe = async (items, db) => {
  return Promise.all(items.map(async (item) => db.save(item)));
};


// 2. Catastrophic ReDoS pattern (OPS-PERF-004)
exports.validateSlugUnsafe = (slug) => {
  const slugRe = /(a+)+$/;
  return slugRe.test(slug);
};


// 3. Axios client instance without timeout configuration (OPS-RES-001)
exports.createPartnerClientUnsafe = () => {
  return axios.create({ baseURL: 'https://api.partner.com' });
};


// 4. Uncleaned setInterval timer leak inside Express handler (OPS-LEAK-002)
exports.startMetricsPollerUnsafe = (req, res) => {
  setInterval(() => refreshMetrics(), 10000);
  res.json({ started: true });
};


// 5. Per-request PrismaClient instantiation leak (OPS-LEAK-003)
exports.getMetricUnsafe = async (req, res) => {
  const client = new PrismaClient();
  const metric = await client.metric.findFirst();
  res.json(metric);
};


// 6. Database pool configured without size limit or timeout (OPS-DB-003)
exports.createDbPoolUnsafe = () => {
  return new Pool({ connectionString: process.env.DATABASE_URL });
};
